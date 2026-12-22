"""
Interactive-ish test: loads the deployed model and runs it against real rows
captured from each attack scenario in own_data/, applying the SAME
preprocessing the live sensor uses (column-name mapping + the microsecond
unit rescaling from the domain-shift fix) before predicting.

Run it yourself any time with:  python test_model.py
"""
import glob
import importlib.util
import os

import joblib
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location("live", os.path.join(ROOT, "dashboard", "03_live_detector.py"))
live = importlib.util.module_from_spec(spec); spec.loader.exec_module(live)
spec2 = importlib.util.spec_from_file_location("clean", os.path.join(ROOT, "preprocessing", "01_clean_preprocess.py"))
clean = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(clean)
LABEL_MAP = clean.LABEL_MAP

bundle = joblib.load(os.path.join(ROOT, "models", "ids_model_finetuned.joblib"))
model, features = bundle["model"], bundle["features"]

print(f"Loaded model: {type(model).__name__}, expects {len(features)} features\n")
print(f"{'file':<24} {'true family':<12} {'predicted':<12} {'confidence':<10}")
print("-" * 62)

for path in sorted(glob.glob(os.path.join(ROOT, "own_data", "*.csv"))):
    df = pd.read_csv(path, low_memory=False, nrows=500)
    if "Label" not in df.columns or len(df) == 0:
        continue
    sample = df.sample(min(3, len(df)), random_state=1).reset_index(drop=True)

    colmap = live.build_column_map(sample.columns, features + ["Label"])
    sample = sample.rename(columns=colmap)
    family = sample["Label"].map(LABEL_MAP).fillna(sample["Label"])

    X = pd.DataFrame({f: pd.to_numeric(sample[f], errors="coerce") if f in sample else 0.0 for f in features})
    for c in live.TIME_UNIT_COLUMNS:
        if c in X.columns:
            X[c] = X[c] * 1_000_000
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")

    preds = model.predict(X)
    probs = model.predict_proba(X).max(axis=1)
    for true, pred, conf in zip(family.values, preds, probs):
        mark = "OK " if true == pred else "!! "
        print(f"{mark}{os.path.basename(path):<21} {str(true):<12} {str(pred):<12} {conf:.2f}")
