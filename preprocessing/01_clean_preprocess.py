"""
Step 1 + 2: Clean and preprocess the CIC-IDS2017 dataset.

Works with the "MachineLearningCVE" CSVs (8 files, ~2.8M rows) and also with the
"TrafficLabelling" CSVs (identifier columns such as IPs/Timestamp are dropped).

Usage:
    python 01_clean_preprocess.py --data-dir path/to/MachineLearningCVE --out-dir data_clean

Outputs (in --out-dir):
    train.parquet, val.parquet, test.parquet   cleaned, split, float32 features + 'Label'
    features.json                              ordered list of feature columns
    cleaning_report.json                       row counts removed at each step (use in your paper)
"""
import argparse
import glob
import json
import os
import re

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

# Fine-grained CIC-IDS2017 labels -> attack families used for training.
LABEL_MAP = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}

# Columns that identify a specific host/session rather than describing behaviour.
# Keeping them lets the model "memorise" the 2017 testbed instead of learning attacks.
ID_COLUMNS = ["Flow ID", "Source IP", "Src IP", "Source Port", "Src Port",
              "Destination IP", "Dst IP", "Timestamp"]


def clean_label(s: str) -> str:
    # The web-attack labels contain a broken dash character (shows as '�' or '\x96').
    s = re.sub(r"[^\x00-\x7F]+", "-", str(s))
    return re.sub(r"\s+", " ", s).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True, help="folder containing the CIC-IDS2017 CSV files")
    ap.add_argument("--out-dir", default="data_clean")
    ap.add_argument("--keep-dst-port", action="store_true",
                    help="keep 'Destination Port' as a feature (off by default: it is a shortcut feature)")
    ap.add_argument("--min-class-count", type=int, default=1000,
                    help="families with fewer rows than this after cleaning are dropped (Heartbleed, Infiltration)")
    ap.add_argument("--test-size", type=float, default=0.15)
    ap.add_argument("--val-size", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    report = {}

    # ---- 1. Load and merge all CSV files -------------------------------------------------
    files = sorted(glob.glob(os.path.join(args.data_dir, "*.csv")))
    if not files:
        raise SystemExit(f"No CSV files found in {args.data_dir}")
    frames = []
    for f in files:
        print(f"Loading {os.path.basename(f)}")
        d = pd.read_csv(f, encoding="latin1", low_memory=False)
        d.columns = d.columns.str.strip()                 # column names have leading spaces
        frames.append(d)
    df = pd.concat(frames, ignore_index=True)
    del frames
    report["rows_loaded"] = len(df)
    print(f"Loaded {len(df):,} rows, {df.shape[1]} columns")

    # ---- 2. Fix labels; drop fully empty rows (TrafficLabelling files have some) ---------
    df = df.dropna(subset=["Label"])
    df["Label"] = df["Label"].map(clean_label)
    report["original_label_counts"] = df["Label"].value_counts().to_dict()

    # ---- 3. Drop identifier and duplicated columns ---------------------------------------
    drop_cols = [c for c in ID_COLUMNS if c in df.columns]
    if "Fwd Header Length.1" in df.columns:               # exact duplicate of 'Fwd Header Length'
        drop_cols.append("Fwd Header Length.1")
    if not args.keep_dst_port and "Destination Port" in df.columns:
        drop_cols.append("Destination Port")
    if "Dst Port" in df.columns and not args.keep_dst_port:
        drop_cols.append("Dst Port")
    df = df.drop(columns=drop_cols)
    report["dropped_columns_identifiers"] = drop_cols

    # ---- 4. Force numeric, handle Infinity / NaN -----------------------------------------
    feat_cols = [c for c in df.columns if c != "Label"]
    df[feat_cols] = df[feat_cols].apply(pd.to_numeric, errors="coerce")
    n_inf = int(np.isinf(df[feat_cols].to_numpy(dtype="float64")).any(axis=1).sum())
    df[feat_cols] = df[feat_cols].replace([np.inf, -np.inf], np.nan)
    n_before = len(df)
    df = df.dropna()
    report["rows_with_inf"] = n_inf
    report["rows_dropped_nan_or_inf"] = n_before - len(df)

    # ---- 5. Remove duplicate rows ----------------------------------------------------------
    n_before = len(df)
    df = df.drop_duplicates()
    report["rows_dropped_duplicates"] = n_before - len(df)

    # ---- 6. Map labels to families, drop unknown / tiny classes ---------------------------
    df["Label"] = df["Label"].map(LABEL_MAP)
    unknown = int(df["Label"].isna().sum())
    df = df.dropna(subset=["Label"])
    report["rows_dropped_unknown_label"] = unknown
    counts = df["Label"].value_counts()
    tiny = counts[counts < args.min_class_count].index.tolist()
    df = df[~df["Label"].isin(tiny)]
    report["families_dropped_too_small"] = {k: int(counts[k]) for k in tiny}

    # ---- 7. Downcast to float32 to save memory --------------------------------------------
    df[feat_cols] = df[feat_cols].astype("float32")

    # ---- 8. Stratified train / validation / test split (BEFORE any scaling/balancing) ----
    train_val, test = train_test_split(df, test_size=args.test_size,
                                       stratify=df["Label"], random_state=args.seed)
    val_rel = args.val_size / (1 - args.test_size)
    train, val = train_test_split(train_val, test_size=val_rel,
                                  stratify=train_val["Label"], random_state=args.seed)

    # ---- 9. Drop constant columns (decided on TRAIN only to avoid leakage) ---------------
    const_cols = [c for c in feat_cols if train[c].nunique() <= 1]
    feat_cols = [c for c in feat_cols if c not in const_cols]
    report["dropped_columns_constant"] = const_cols
    keep = feat_cols + ["Label"]
    train, val, test = train[keep], val[keep], test[keep]

    # ---- 10. Save ---------------------------------------------------------------------------
    for name, part in [("train", train), ("val", val), ("test", test)]:
        part.reset_index(drop=True).to_parquet(os.path.join(args.out_dir, f"{name}.parquet"))
    with open(os.path.join(args.out_dir, "features.json"), "w") as fh:
        json.dump(feat_cols, fh, indent=2)

    report["final_rows"] = {"train": len(train), "val": len(val), "test": len(test)}
    report["final_feature_count"] = len(feat_cols)
    report["final_class_counts"] = df["Label"].value_counts().to_dict()
    report = json.loads(json.dumps(report, default=int))
    with open(os.path.join(args.out_dir, "cleaning_report.json"), "w") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))
    print(f"\nSaved to {args.out_dir}/")


if __name__ == "__main__":
    main()
