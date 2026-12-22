#!/bin/bash
# Capture + label real lab traffic for fine-tuning, one scenario at a time (sensor restarted
# fresh before each so each flows.csv is an isolated, cleanly-labelled capture).
set -e
cd "$(dirname "$0")/.."
COMPOSE="docker compose -f lab/docker-compose.yml"
mkdir -p own_data

capture_one () {
    local scenario="$1" label="$2" duration="$3" attacker_svc="${4:-idslab-attacker1-1}"
    echo "=== $scenario (label=$label, duration=${duration}s) ==="
    MSYS_NO_PATHCONV=1 $COMPOSE up -d --force-recreate sensor >/dev/null 2>&1
    sleep 6
    if [ "$scenario" = "DDoS" ]; then
        MSYS_NO_PATHCONV=1 docker exec -d idslab-attacker1-1 python3 /opt/scenarios.py DDoS --target victim --duration "$duration"
        MSYS_NO_PATHCONV=1 docker exec -d idslab-attacker2-1 python3 /opt/scenarios.py DDoS --target victim --duration "$duration"
        MSYS_NO_PATHCONV=1 docker exec    idslab-attacker3-1 python3 /opt/scenarios.py DDoS --target victim --duration "$duration"
    elif [ "$scenario" = "BENIGN" ]; then
        MSYS_NO_PATHCONV=1 docker exec idslab-client-1 python3 /opt/scenarios.py BENIGN --target victim --duration "$duration" || true
    else
        MSYS_NO_PATHCONV=1 docker exec "$attacker_svc" python3 /opt/scenarios.py "$scenario" --target victim --duration "$duration"
    fi
    echo "waiting for idle-timeout flush..."
    sleep 16
    local n
    n=$(wc -l < lab/results/flows.csv)
    echo "flows captured: $((n - 1))"
    local out="own_data/$(echo "$scenario" | tr ' /' '__').csv"
    if [ "$scenario" = "BENIGN" ]; then
        python preprocessing/05_label_own_capture.py --flows lab/results/flows.csv --label BENIGN --out "$out"
    else
        local ip="172.30.0.21"
        [ "$attacker_svc" = "idslab-attacker2-1" ] && ip="172.30.0.22"
        if [ "$scenario" = "DDoS" ]; then
            python - <<PY
import pandas as pd
df = pd.read_csv("lab/results/flows.csv", low_memory=False)
df["Label"] = ["DDoS" if (s in ("172.30.0.21","172.30.0.22","172.30.0.23") or d in ("172.30.0.21","172.30.0.22","172.30.0.23")) else "BENIGN"
               for s, d in zip(df.get("src_ip", df.get("Source IP","")), df.get("dst_ip", df.get("Destination IP","")))]
df.to_csv("$out", index=False)
print(f"Wrote {len(df)} flows to $out\n", df["Label"].value_counts().to_string())
PY
        else
            python preprocessing/05_label_own_capture.py --flows lab/results/flows.csv --attacker-ip "$ip" --label "$label" --out "$out"
        fi
    fi
}

capture_one "PortScan"      "PortScan"       45
capture_one "SSH-Patator"   "SSH-Patator"    45
capture_one "FTP-Patator"   "FTP-Patator"    45
capture_one "DoS slowloris" "DoS slowloris"  45
capture_one "DoS Hulk"      "DoS Hulk"       45
capture_one "DDoS"          "DDoS"           40
capture_one "Web Attack"    "Web Attack - XSS" 45
capture_one "Bot"           "Bot"            60
capture_one "Infiltration"  "Infiltration"   60
capture_one "Heartbleed"    "Heartbleed"     45
capture_one "BENIGN"        "BENIGN"         60

echo "=== done. own_data/: ==="
ls -la own_data/
