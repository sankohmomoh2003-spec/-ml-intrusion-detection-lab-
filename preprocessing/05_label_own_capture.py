"""
Turn flows YOU captured in your lab (with CICFlowMeter) into labelled training data that
01_clean_preprocess.py can read, so you can test and fine-tune the model on your own network.

Record one scenario at a time (e.g. 10 min normal use, then 5 min of the SSH brute force),
each into its own CSV. Every flow to/from the attacker IP gets --label, everything else BENIGN.

Usage:
    python 05_label_own_capture.py --flows ssh_bruteforce.csv --attacker-ip 192.168.56.10 \
        --label SSH-Patator --out own_data/ssh_bruteforce_labelled.csv
    python 05_label_own_capture.py --flows normal.csv --label BENIGN --out own_data/normal_labelled.csv

--label must be one of the original CIC-IDS2017 label names (see LABEL_MAP in 01_clean_preprocess.py),
e.g. BENIGN, DoS Hulk, DoS slowloris, PortScan, FTP-Patator, SSH-Patator, "Web Attack - XSS".
Then run 01_clean_preprocess.py with --data-dir own_data (alone, or copied next to the CIC CSVs).
"""
import argparse
import importlib.util
import os

import pandas as pd

here = os.path.dirname(os.path.abspath(__file__))
# 03_live_detector.py lives in ../dashboard (project layout) or next to this file
_live = os.path.join(here, "..", "dashboard", "03_live_detector.py")
if not os.path.exists(_live):
    _live = os.path.join(here, "03_live_detector.py")
spec = importlib.util.spec_from_file_location("live", _live)
live = importlib.util.module_from_spec(spec); spec.loader.exec_module(live)

# Every CIC-IDS2017 feature name, so CICFlowMeter's names can be mapped back to them.
CIC_FEATURES = sorted(set(live.ALIASES.values()) | {
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "CWE Flag Count", "Down/Up Ratio", "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "Timestamp"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--attacker-ip", help="flows involving this IP get --label; others BENIGN")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    df = pd.read_csv(args.flows, low_memory=False)
    df = df.rename(columns=live.build_column_map(df.columns, CIC_FEATURES))
    if args.attacker_ip:
        involved = (df.get("Source IP") == args.attacker_ip) | (df.get("Destination IP") == args.attacker_ip)
        df["Label"] = ["BENIGN" if not x else args.label for x in involved]
    else:
        df["Label"] = args.label
    keep = [c for c in df.columns if c in CIC_FEATURES or c in ("Source IP", "Destination IP", "Label")]
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    df[keep].to_csv(args.out, index=False)
    print(f"Wrote {len(df)} flows to {args.out}\n{df['Label'].value_counts().to_string()}")


if __name__ == "__main__":
    main()
