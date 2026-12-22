"""
Step 3 + 4: Balance the training set, select features, train several models,
compare them, and save the best one for live deployment.

Usage:
    python 02_train.py --data-dir data_clean --out-dir models --top-k 30

Outputs (in --out-dir):
    ids_model.joblib            best model bundle (model + features + labels) used by 03_live_detector.py
    results.json                accuracy / precision / recall / F1 / timing for every model
    report_<model>.txt          per-class classification report on the TEST set
    cm_<model>.png              confusion matrix (normalised) on the TEST set
    feature_importance.png      top features (Random Forest)
"""
import argparse
import json
import os
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, ConfusionMatrixDisplay)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None
try:
    from imblearn.over_sampling import SMOTE
except ImportError:
    SMOTE = None


def balance(train: pd.DataFrame, max_per_class: int, smote_min: int, seed: int):
    """Undersample big classes (BENIGN) and optionally SMOTE small ones. TRAIN SET ONLY."""
    parts = []
    for label, grp in train.groupby("Label"):
        parts.append(grp.sample(n=min(len(grp), max_per_class), random_state=seed))
    out = pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)
    X, y = out.drop(columns="Label"), out["Label"]
    if smote_min and SMOTE is not None:
        counts = y.value_counts()
        target = {c: smote_min for c, n in counts.items() if n < smote_min}
        if target:
            k = max(1, min(5, int(counts.min()) - 1))
            X, y = SMOTE(sampling_strategy=target, k_neighbors=k, random_state=seed).fit_resample(X, y)
    return X, y


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data_clean")
    ap.add_argument("--out-dir", default="models")
    ap.add_argument("--max-per-class", type=int, default=200_000,
                    help="cap rows per class in TRAIN (undersamples BENIGN)")
    ap.add_argument("--smote-min", type=int, default=20_000,
                    help="oversample classes below this count with SMOTE (0 = off)")
    ap.add_argument("--top-k", type=int, default=30,
                    help="keep the k most important features (0 = keep all)")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)

    train = pd.read_parquet(os.path.join(args.data_dir, "train.parquet"))
    val = pd.read_parquet(os.path.join(args.data_dir, "val.parquet"))
    test = pd.read_parquet(os.path.join(args.data_dir, "test.parquet"))
    print("Train class counts before balancing:\n", train["Label"].value_counts(), "\n")

    X_tr, y_tr = balance(train, args.max_per_class, args.smote_min, args.seed)
    print("Train class counts after balancing:\n", y_tr.value_counts(), "\n")

    le = LabelEncoder().fit(pd.concat([train["Label"], val["Label"], test["Label"]]))
    y_tr_enc = le.transform(y_tr)

    # ---- Feature selection with Random Forest importance (on TRAIN only) ------------------
    features = list(X_tr.columns)
    selector = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=args.seed,
                                      class_weight="balanced_subsample")
    selector.fit(X_tr, y_tr_enc)
    imp = pd.Series(selector.feature_importances_, index=features).sort_values(ascending=False)
    imp.to_csv(os.path.join(args.out_dir, "feature_importance.csv"))
    top = imp.head(25)[::-1]
    plt.figure(figsize=(8, 8)); plt.barh(top.index, top.values); plt.xlabel("Importance")
    plt.title("Top 25 features (Random Forest)"); plt.tight_layout()
    plt.savefig(os.path.join(args.out_dir, "feature_importance.png"), dpi=150); plt.close()
    if args.top_k and args.top_k < len(features):
        features = imp.index[: args.top_k].tolist()
        print(f"Selected top {args.top_k} features")

    X_tr = X_tr[features]
    X_val, y_val = val[features], le.transform(val["Label"])
    X_te, y_te = test[features], le.transform(test["Label"])

    models = {
        "LogisticRegression": make_pipeline(StandardScaler(),
                                            LogisticRegression(max_iter=1000, class_weight="balanced")),
        "DecisionTree": DecisionTreeClassifier(random_state=args.seed, class_weight="balanced"),
        "RandomForest": RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=args.seed,
                                               class_weight="balanced_subsample"),
    }
    if XGBClassifier is not None:
        models["XGBoost"] = XGBClassifier(n_estimators=300, max_depth=10, learning_rate=0.1,
                                          tree_method="hist", n_jobs=-1, random_state=args.seed,
                                          eval_metric="mlogloss")

    benign_id = int(le.transform(["BENIGN"])[0])
    results, fitted = {}, {}
    for name, model in models.items():
        print(f"\n=== {name} ===")
        t0 = time.time(); model.fit(X_tr, y_tr_enc); train_s = time.time() - t0
        val_f1 = f1_score(y_val, model.predict(X_val), average="macro")
        t0 = time.time(); pred = model.predict(X_te); infer_s = time.time() - t0

        # Binary view: did we correctly say "attack" vs "benign"?
        yb, pb = (y_te != benign_id), (pred != benign_id)
        results[name] = {
            "val_macro_f1": val_f1,
            "test_accuracy": accuracy_score(y_te, pred),
            "test_macro_precision": precision_score(y_te, pred, average="macro", zero_division=0),
            "test_macro_recall": recall_score(y_te, pred, average="macro", zero_division=0),
            "test_macro_f1": f1_score(y_te, pred, average="macro"),
            "test_weighted_f1": f1_score(y_te, pred, average="weighted"),
            "binary_detection_rate": recall_score(yb, pb),
            "binary_false_alarm_rate": float((pb & ~yb).sum() / max(1, (~yb).sum())),
            "train_seconds": train_s,
            "inference_us_per_flow": 1e6 * infer_s / len(X_te),
        }
        print(json.dumps(results[name], indent=2))
        rep = classification_report(y_te, pred, target_names=le.classes_, digits=4)
        print(rep)
        with open(os.path.join(args.out_dir, f"report_{name}.txt"), "w") as fh:
            fh.write(rep)
        cm = confusion_matrix(y_te, pred, normalize="true")
        fig, ax = plt.subplots(figsize=(8, 7))
        ConfusionMatrixDisplay(cm, display_labels=le.classes_).plot(ax=ax, values_format=".3f",
                                                                     xticks_rotation=45, colorbar=False)
        ax.set_title(f"{name} - normalised confusion matrix (test)")
        plt.tight_layout(); plt.savefig(os.path.join(args.out_dir, f"cm_{name}.png"), dpi=150); plt.close()
        fitted[name] = model

    # Pick the best model on the VALIDATION set (not the test set) to keep the test set honest.
    best = max(results, key=lambda n: results[n]["val_macro_f1"])
    print(f"\nBest model on validation macro-F1: {best}")
    joblib.dump({"model": fitted[best], "features": features, "classes": list(le.classes_),
                 "model_name": best}, os.path.join(args.out_dir, "ids_model.joblib"))
    with open(os.path.join(args.out_dir, "results.json"), "w") as fh:
        json.dump({"best_model": best, "features": features, "results": results}, fh, indent=2)
    print(pd.DataFrame(results).T.round(4).to_string())


if __name__ == "__main__":
    main()
