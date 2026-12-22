"""
Step 5: Real-time detection on the server (victim) machine.

CICFlowMeter captures packets on the network interface and appends one row per finished
flow to a CSV file. This script follows that CSV, classifies every new flow with the
trained model, prints/logs alerts, and can POST them to a webhook (dashboard, Telegram bot...).

Run CICFlowMeter first, e.g. the Python version:
    sudo cicflowmeter -i eth0 -c flows.csv
then:
    python 03_live_detector.py --flows flows.csv --model models/ids_model.joblib

It understands the column names of the CIC-IDS2017 CSVs, CICFlowMeter-V4 (Java) and the
Python 'cicflowmeter' package; they are mapped to the names the model was trained on.
"""
import argparse
import csv
import json
import os
import re
import time
import urllib.request
from datetime import datetime

import joblib
import numpy as np
import pandas as pd

# CICFlowMeter-V4 / python-cicflowmeter name  ->  CIC-IDS2017 training name
ALIASES = {
    "Dst Port": "Destination Port", "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets", "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max", "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean", "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max", "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean", "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s",
    "Fwd IAT Tot": "Fwd IAT Total", "Bwd IAT Tot": "Bwd IAT Total",
    "Fwd Header Len": "Fwd Header Length", "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s", "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length", "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean", "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count", "SYN Flag Cnt": "SYN Flag Count", "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count", "ACK Flag Cnt": "ACK Flag Count", "URG Flag Cnt": "URG Flag Count",
    "ECE Flag Cnt": "ECE Flag Count", "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size", "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk", "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
    "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate", "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk", "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets", "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets", "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "Init_Win_bytes_forward", "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd", "Fwd Seg Size Min": "min_seg_size_forward",
    "Src IP": "Source IP", "Dst IP": "Destination IP", "Src Port": "Source Port",
}


# CIC-IDS2017 stores Flow Duration / *IAT* / Active_* / Idle_* in MICROSECONDS (e.g. Flow Duration
# up to 1.2e8 = 120s). The Python 'cicflowmeter' package (unlike the Java CICFlowMeter-V4 the
# ALIASES table above was written for) reports these same quantities in SECONDS (e.g. 0.0013).
# Left unconverted, every live flow's timing features are ~1e6x smaller than training data, which
# silently breaks the model (it ends up predicting BENIGN almost regardless of the real traffic).
TIME_UNIT_COLUMNS = [c for c in (
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
)]


def is_python_cicflowmeter(header) -> bool:
    """The Python package's own columns are snake_case ('flow_duration'); CICFlowMeter-V4 (Java)
    and the original CIC-IDS2017 CSVs use 'Flow Duration' / 'Flow Byts/s' style names."""
    return "flow_duration" in header or "src_ip" in header


def key(name: str) -> str:
    """'Flow Byts/s', 'flow_byts_s' and 'Flow Byts s' all become 'flowbytss'."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def build_column_map(columns, features):
    lookup = {key(f): f for f in features}
    lookup.update({key(a): t for a, t in ALIASES.items()})
    for extra in ("Source IP", "Destination IP", "Source Port", "Destination Port", "Timestamp"):
        lookup.setdefault(key(extra), extra)
    return {c: lookup[key(c)] for c in columns if key(c) in lookup}


def send_webhook(url, payload):
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=3)
    except Exception as e:  # never let alerting crash detection
        print(f"[webhook error] {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", required=True, help="CSV file CICFlowMeter is writing to")
    ap.add_argument("--model", default="models/ids_model.joblib")
    ap.add_argument("--threshold", type=float, default=0.80, help="min probability to raise an alert")
    ap.add_argument("--cooldown", type=int, default=30,
                    help="seconds before re-alerting the same (source IP, attack type)")
    ap.add_argument("--alert-log", default="alerts.jsonl")
    ap.add_argument("--webhook", default=None, help="optional URL to POST alerts to")
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--from-start", action="store_true", help="also classify rows already in the file")
    args = ap.parse_args()

    bundle = joblib.load(args.model)
    model, features, classes = bundle["model"], bundle["features"], bundle["classes"]
    print(f"Loaded {bundle['model_name']} | {len(features)} features | classes: {classes}")

    while not os.path.exists(args.flows):
        print(f"Waiting for {args.flows} ..."); time.sleep(2)

    last_alert, header, colmap, warned = {}, None, None, False
    stats = {c: 0 for c in classes}
    with open(args.flows, newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        while header is None:
            time.sleep(args.poll); header = next(reader, None)
        colmap = build_column_map(header, features)
        mapped = set(colmap.values())
        missing = [f for f in features if f not in mapped]
        if missing:
            print(f"[warning] {len(missing)} model features not found in flow CSV, filled with 0: {missing}")
        fix_time_units = is_python_cicflowmeter(header)
        if fix_time_units:
            print("[info] Python cicflowmeter input detected: rescaling Duration/IAT/Active/Idle "
                  "columns from seconds to microseconds to match CIC-IDS2017 training data.")
        if not args.from_start:
            for _ in reader:   # skip rows already present
                pass
        print("Monitoring... (Ctrl+C to stop)")

        while True:
            try:
                rows = [r for r in reader if r and r != header]
            except OSError as e:
                # Transient read error (seen under heavy write load on some bind-mounted
                # filesystems, e.g. Docker Desktop's file sharing on Windows/Mac): back off
                # and keep going rather than letting a hiccup kill the whole detector.
                print(f"[warning] transient read error on {args.flows}: {e}; retrying")
                time.sleep(args.poll)
                continue
            if not rows:
                time.sleep(args.poll); continue
            df = pd.DataFrame(rows, columns=header[:len(rows[0])] if len(rows[0]) < len(header) else header)
            df = df.rename(columns=colmap)
            X = pd.DataFrame({f: pd.to_numeric(df[f], errors="coerce") if f in df else 0.0 for f in features})
            if fix_time_units:
                for c in TIME_UNIT_COLUMNS:
                    if c in X.columns:
                        X[c] = X[c] * 1_000_000
            X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")

            proba = model.predict_proba(X)
            pred_idx, conf = proba.argmax(axis=1), proba.max(axis=1)
            now = time.time()
            for i in range(len(X)):
                label = classes[pred_idx[i]]
                stats[label] += 1
                if label == "BENIGN" or conf[i] < args.threshold:
                    continue
                src = df["Source IP"].iloc[i] if "Source IP" in df else "?"
                dst = df["Destination IP"].iloc[i] if "Destination IP" in df else "?"
                dport = df["Destination Port"].iloc[i] if "Destination Port" in df else "?"
                if now - last_alert.get((src, label), 0) < args.cooldown:
                    continue
                last_alert[(src, label)] = now
                alert = {"time": datetime.now().isoformat(timespec="seconds"), "ts": round(now, 3), "attack": label,
                         "confidence": round(float(conf[i]), 3), "src_ip": src, "dst_ip": dst,
                         "dst_port": dport}
                print(f"\033[91m[ALERT] {alert['time']}  {label:<12} conf={alert['confidence']:.2f}  "
                      f"{src} -> {dst}:{dport}\033[0m")
                with open(args.alert_log, "a") as lf:
                    lf.write(json.dumps(alert) + "\n")
                if args.webhook:
                    send_webhook(args.webhook, alert)
            print(f"[stats] " + "  ".join(f"{k}={v}" for k, v in stats.items() if v), end="\r")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
