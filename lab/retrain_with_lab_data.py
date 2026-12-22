"""
Fine-tune the IDS model with real traffic captured from this Docker lab (own_data/*.csv, made by
lab/capture_own_data.sh + preprocessing/05_label_own_capture.py), to close the domain-shift gap
between CIC-IDS2017 (2017 Ethernet, Java CICFlowMeter) and this virtualized lab network (Python
cicflowmeter). Keeps the original CIC-IDS2017 rows in training too, so the model does not forget
the broader 2017 attack variety - it just also learns what these same attack families look like
on THIS network.

Usage:
    python lab/retrain_with_lab_data.py

Outputs:
    models/ids_model_finetuned.joblib   same bundle format as 02_train.py's output
    models/finetune_report.json         before/after metrics on held-out lab traffic + original test set
"""
import glob
import importlib.util
import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Reuse the live detector's column-name mapping / time-unit fix, and the family label map.
spec = importlib.util.spec_from_file_location("live", os.path.join(ROOT, "dashboard", "03_live_detector.py"))
live = importlib.util.module_from_spec(spec); spec.loader.exec_module(live)
spec2 = importlib.util.spec_from_file_location("clean", os.path.join(ROOT, "preprocessing", "01_clean_preprocess.py"))
clean = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(clean)
LABEL_MAP = clean.LABEL_MAP


def load_own_csv(path, features):
    df = pd.read_csv(path, low_memory=False)
    colmap = live.build_column_map(df.columns, features + ["Label"])
    df = df.rename(columns=colmap)
    if "Label" not in df.columns:
        raise ValueError(f"{path}: no Label column after mapping")
    family = df["Label"].map(LABEL_MAP).fillna(df["Label"])  # already-family labels (e.g. BENIGN) pass through
    X = pd.DataFrame({f: pd.to_numeric(df[f], errors="coerce") if f in df else 0.0 for f in features})
    for c in live.TIME_UNIT_COLUMNS:
        if c in X.columns:
            X[c] = X[c] * 1_000_000
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    X["Label"] = family.values
    return X


def balance_replicate(df, target_per_class, seed=42):
    """Cap oversized classes, oversample (with replacement) undersized ones to target_per_class."""
    parts = []
    for label, grp in df.groupby("Label"):
        if len(grp) >= target_per_class:
            parts.append(grp.sample(n=target_per_class, random_state=seed))
        else:
            parts.append(grp.sample(n=target_per_class, replace=True, random_state=seed))
    return pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)


def main():
    bundle = joblib.load(os.path.join(ROOT, "models", "ids_model.joblib"))
    old_model, features, classes = bundle["model"], bundle["features"], bundle["classes"]

    # --- own lab data: split each file 80/20 into fine-tune-train / held-out-eval ---------------
    own_train_parts, own_eval_parts = [], []
    for path in sorted(glob.glob(os.path.join(ROOT, "own_data", "*.csv"))):
        df = load_own_csv(path, features)
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        cut = max(1, int(len(df) * 0.8))
        own_train_parts.append(df.iloc[:cut])
        own_eval_parts.append(df.iloc[cut:] if len(df) > cut else df.iloc[:cut])  # tiny files: eval=train
        print(f"{os.path.basename(path):20s} {len(df):6d} rows  label={df['Label'].iloc[0]}")
    own_train = pd.concat(own_train_parts, ignore_index=True)
    own_eval = pd.concat(own_eval_parts, ignore_index=True)

    # --- original CIC-IDS2017 training rows, restricted to the model's feature set --------------
    orig_train = pd.read_parquet(os.path.join(ROOT, "data_clean", "train.parquet"))[features + ["Label"]]
    orig_test = pd.read_parquet(os.path.join(ROOT, "data_clean", "test.parquet"))[features + ["Label"]]

    # --- combine: original rows (capped) + lab rows (oversampled so tiny classes aren't drowned) -
    orig_capped = pd.concat(
        [g.sample(n=min(len(g), 50_000), random_state=42) for _, g in orig_train.groupby("Label")],
        ignore_index=True)
    own_balanced = balance_replicate(own_train, target_per_class=5_000)
    combined = pd.concat([orig_capped, own_balanced], ignore_index=True).sample(frac=1, random_state=42)

    X_tr, y_tr = combined[features], combined["Label"]
    new_model = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42,
                                        class_weight="balanced_subsample")
    print(f"\nTraining on {len(X_tr):,} rows ({orig_capped['Label'].value_counts().to_dict()} original + "
          f"{own_balanced['Label'].value_counts().to_dict()} lab-balanced)...")
    new_model.fit(X_tr, y_tr)

    def evaluate(model, df, name, decode=False):
        pred = model.predict(df[features])
        if decode:  # old_model was trained on sklearn LabelEncoder ints, not raw class strings
            pred = np.asarray(classes)[pred]
        f1 = f1_score(df["Label"], pred, average="macro", zero_division=0)
        rep = classification_report(df["Label"], pred, zero_division=0, digits=3)
        print(f"\n=== {name} (macro-F1={f1:.3f}) ===\n{rep}")
        return f1, rep

    print("\n--- BEFORE fine-tuning (original model) ---")
    old_on_own_f1, old_on_own_rep = evaluate(old_model, own_eval, "OLD model on held-out LAB traffic", decode=True)
    old_on_test_f1, _ = evaluate(old_model, orig_test, "OLD model on original CIC-IDS2017 test set", decode=True)

    print("\n--- AFTER fine-tuning (new model) ---")
    new_on_own_f1, new_on_own_rep = evaluate(new_model, own_eval, "NEW model on held-out LAB traffic")
    new_on_test_f1, _ = evaluate(new_model, orig_test, "NEW model on original CIC-IDS2017 test set")

    out_dir = os.path.join(ROOT, "models")
    joblib.dump({"model": new_model, "features": features, "classes": sorted(combined["Label"].unique().tolist()),
                 "model_name": "RandomForest-finetuned"}, os.path.join(out_dir, "ids_model_finetuned.joblib"))
    with open(os.path.join(out_dir, "finetune_report.json"), "w") as fh:
        json.dump({
            "lab_eval_rows": len(own_eval),
            "before": {"lab_macro_f1": old_on_own_f1, "original_test_macro_f1": old_on_test_f1},
            "after": {"lab_macro_f1": new_on_own_f1, "original_test_macro_f1": new_on_test_f1},
            "before_report_on_lab_traffic": old_on_own_rep,
            "after_report_on_lab_traffic": new_on_own_rep,
        }, fh, indent=2)
    print(f"\nSaved models/ids_model_finetuned.joblib and models/finetune_report.json")
    print(f"Lab-traffic macro-F1: {old_on_own_f1:.3f} -> {new_on_own_f1:.3f}")
    print(f"Original-test macro-F1: {old_on_test_f1:.3f} -> {new_on_test_f1:.3f} (should stay high)")


if __name__ == "__main__":
    main()
