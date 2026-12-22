"""
Adds Heartbleed as a real output class to the fine-tuned model, the same way
add_infiltration_class.py did for Infiltration. Heartbleed was dropped entirely during
preprocessing (01_clean_preprocess.py) for having only 11 rows in all of CIC-IDS2017 - even
fewer than Infiltration's 36. This script combines those 11 original rows (already in the
correct microsecond units) with 45 real Heartbleed flows captured live from this lab
(own_data/Heartbleed.csv, seconds-unit, rescaled like any other lab capture) and adds
Heartbleed to the existing fine-tuned model.

Usage:
    python lab/add_heartbleed_class.py

Outputs:
    models/ids_model_finetuned.joblib   overwritten, now with a Heartbleed class
    models/heartbleed_report.json       before/after evaluation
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

spec = importlib.util.spec_from_file_location("live", os.path.join(ROOT, "dashboard", "03_live_detector.py"))
live = importlib.util.module_from_spec(spec); spec.loader.exec_module(live)
spec2 = importlib.util.spec_from_file_location("clean", os.path.join(ROOT, "preprocessing", "01_clean_preprocess.py"))
clean = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(clean)
LABEL_MAP = clean.LABEL_MAP


def load_own_csv(path, features):
    df = pd.read_csv(path, low_memory=False)
    colmap = live.build_column_map(df.columns, features + ["Label"])
    df = df.rename(columns=colmap)
    family = df["Label"].map(LABEL_MAP).fillna(df["Label"])
    X = pd.DataFrame({f: pd.to_numeric(df[f], errors="coerce") if f in df else 0.0 for f in features})
    for c in live.TIME_UNIT_COLUMNS:
        if c in X.columns:
            X[c] = X[c] * 1_000_000
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    X["Label"] = family.values
    return X


def balance_replicate(df, target_per_class, seed=42):
    parts = []
    for label, grp in df.groupby("Label"):
        if len(grp) >= target_per_class:
            parts.append(grp.sample(n=target_per_class, random_state=seed))
        else:
            parts.append(grp.sample(n=target_per_class, replace=True, random_state=seed))
    return pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)


def main():
    bundle = joblib.load(os.path.join(ROOT, "models", "ids_model_finetuned.joblib"))
    old_model, features = bundle["model"], bundle["features"]

    # --- the 11 original raw CIC-IDS2017 Heartbleed rows (already correct units) ----------------
    raw = pd.read_csv(os.path.join(ROOT, "Datasets", "Wednesday-workingHours.pcap_ISCX.csv"), low_memory=False)
    raw.columns = raw.columns.str.strip()
    hb_raw = raw[raw["Label"] == "Heartbleed"][features].apply(pd.to_numeric, errors="coerce")
    hb_raw = hb_raw.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    hb_raw["Label"] = "Heartbleed"
    hb_raw = hb_raw.sample(frac=1, random_state=42).reset_index(drop=True)
    cut = max(1, int(len(hb_raw) * 0.8))
    raw_train, raw_eval = hb_raw.iloc[:cut], hb_raw.iloc[cut:]
    print(f"Original Heartbleed rows: {len(hb_raw)} (train={len(raw_train)}, eval={len(raw_eval)})")

    # --- lab-captured traffic for every class, same as retrain_with_lab_data.py -----------------
    own_train_parts, own_eval_parts = [], []
    for path in sorted(glob.glob(os.path.join(ROOT, "own_data", "*.csv"))):
        df = load_own_csv(path, features)
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        cut = max(1, int(len(df) * 0.8))
        own_train_parts.append(df.iloc[:cut])
        own_eval_parts.append(df.iloc[cut:] if len(df) > cut else df.iloc[:cut])
        print(f"{os.path.basename(path):20s} {len(df):6d} rows  label={df['Label'].iloc[0]}")
    own_train = pd.concat(own_train_parts, ignore_index=True)
    own_eval = pd.concat(own_eval_parts, ignore_index=True)

    orig_train = pd.read_parquet(os.path.join(ROOT, "data_clean", "train.parquet"))[features + ["Label"]]
    orig_test = pd.read_parquet(os.path.join(ROOT, "data_clean", "test.parquet"))[features + ["Label"]]

    orig_capped = pd.concat(
        [g.sample(n=min(len(g), 50_000), random_state=42) for _, g in orig_train.groupby("Label")],
        ignore_index=True)
    own_balanced = balance_replicate(own_train[own_train["Label"] != "Heartbleed"], target_per_class=5_000)
    # Heartbleed gets both the raw original rows (replicated) and the lab capture (replicated),
    # combined before oversampling so the class sees both traffic styles, not just one.
    hb_combined = pd.concat([raw_train, own_train[own_train["Label"] == "Heartbleed"]], ignore_index=True)
    hb_balanced = hb_combined.sample(n=5_000, replace=True, random_state=42)

    combined = pd.concat([orig_capped, own_balanced, hb_balanced], ignore_index=True).sample(frac=1, random_state=42)

    X_tr, y_tr = combined[features], combined["Label"]
    new_model = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42,
                                        class_weight="balanced_subsample")
    print(f"\nTraining on {len(X_tr):,} rows, classes: {sorted(y_tr.unique())}")
    new_model.fit(X_tr, y_tr)

    def evaluate(model, df, name):
        pred = model.predict(df[features])
        f1 = f1_score(df["Label"], pred, average="macro", zero_division=0)
        rep = classification_report(df["Label"], pred, zero_division=0, digits=3)
        print(f"\n=== {name} (macro-F1={f1:.3f}) ===\n{rep}")
        return f1, rep

    # held-out Heartbleed-only check: raw eval rows + lab eval rows
    hb_eval = pd.concat([raw_eval, own_eval[own_eval["Label"] == "Heartbleed"]], ignore_index=True)
    print("\n--- BEFORE (old model has no Heartbleed class at all) ---")
    before_pred = old_model.predict(hb_eval[features])
    print("Old model's predictions on held-out Heartbleed traffic:", pd.Series(before_pred).value_counts().to_dict())

    print("\n--- AFTER (new model) ---")
    own_eval_all = own_eval  # includes Heartbleed, matches prior scripts' convention
    new_on_own_f1, new_on_own_rep = evaluate(new_model, own_eval_all, "NEW model on held-out LAB traffic (all classes)")
    new_on_test_f1, _ = evaluate(new_model, orig_test, "NEW model on original CIC-IDS2017 test set (no Heartbleed rows)")
    hb_f1, hb_rep = evaluate(new_model, hb_eval, "NEW model on held-out Heartbleed traffic only")

    out_dir = os.path.join(ROOT, "models")
    joblib.dump({"model": new_model, "features": features, "classes": sorted(combined["Label"].unique().tolist()),
                 "model_name": "RandomForest-finetuned-with-heartbleed"},
                os.path.join(out_dir, "ids_model_finetuned.joblib"))
    with open(os.path.join(out_dir, "heartbleed_report.json"), "w") as fh:
        json.dump({
            "heartbleed_eval_rows": len(hb_eval),
            "old_model_predictions_on_heartbleed": pd.Series(before_pred).value_counts().to_dict(),
            "new_model_heartbleed_f1": hb_f1,
            "new_model_lab_macro_f1": new_on_own_f1,
            "new_model_original_test_macro_f1": new_on_test_f1,
            "new_model_heartbleed_report": hb_rep,
        }, fh, indent=2)
    print(f"\nSaved models/ids_model_finetuned.joblib (now with Heartbleed) and models/heartbleed_report.json")


if __name__ == "__main__":
    main()
