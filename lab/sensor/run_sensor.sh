#!/bin/sh
# Sensor shares the victim's network namespace, so eth0 here is the victim's NIC.
export PYTHONUNBUFFERED=1
mkdir -p /project/lab/results
rm -f /project/lab/results/flows.csv /project/lab/results/alerts.jsonl
# cicflowmeter flushes flows that time out / end; --from-start isn't needed because the file starts empty.
cicflowmeter -i eth0 -c /project/lab/results/flows.csv &
sleep 3
exec python -u /project/dashboard/03_live_detector.py \
     --flows /project/lab/results/flows.csv --model "${MODEL_PATH:-/project/models/ids_model.joblib}" \
     --alert-log /project/lab/results/alerts.jsonl --threshold "${THRESHOLD:-0.80}" --from-start
