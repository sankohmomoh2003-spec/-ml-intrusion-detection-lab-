# ML-Based Network Intrusion Detection Lab (CIC-IDS2017)

A complete, end-to-end intrusion detection system: a classifier trained on the CIC-IDS2017 dataset,
an isolated Docker lab that both attacks and defends, and a live sensor that captures real traffic,
classifies it, and tells you *what* the attack is and *where* it came from.

Three things live in this repo:
1. **An offline ML pipeline** that cleans CIC-IDS2017, trains and compares models, and picks the best one.
2. **A containerised attack/defence testbed** (victim + 3 attackers + a benign client + a sensor) that
   generates real attack traffic and captures it with a live flow exporter.
3. **A fine-tuning + evaluation loop** that measures the gap between offline accuracy and live
   deployment accuracy (the central finding of this project - see "The domain-shift problem" below),
   closes it, and scores the final system end-to-end against ground truth.

```
            172.30.0.0/24  (docker "internal" network - no internet, no host LAN)
 attacker1/2/3 ──────────►  victim (web+SSH+FTP, weak creds)  ◄── client (benign traffic)
 .21 .22 .23                 .10        ▲
                                        │ shares network namespace
                                     sensor: CICFlowMeter → ML model → alerts.jsonl
```

---

## 1. Concepts

**Flow-based detection.** Instead of inspecting individual packets, the system groups packets into
*flows* (one direction-pair of src/dst IP + port + protocol, from first packet to timeout/FIN) and
computes ~80 statistics per flow - duration, packet sizes, inter-arrival times, flag counts, etc.
This is what CIC-IDS2017 itself provides, and what the live sensor recomputes from real packets with
`cicflowmeter`. The model never sees raw packets or payloads, only these flow statistics.

**CIC-IDS2017.** A public benchmark dataset (Sharafaldin et al., 2018) of 5 days of labelled benign and
attack traffic (DoS, DDoS, PortScan, Brute Force, Web Attack, Bot, Infiltration, Heartbleed), released
as CSV files of pre-computed flow features.

**Classes added back after live testing exposed gaps.** Bot, Infiltration, and Heartbleed were all
originally either dropped during preprocessing (Infiltration: 36 rows, Heartbleed: 11 rows - too few to
model reliably) or never adapted to this lab's traffic (Bot). Running each scenario live confirmed every
one of them was missed; each was fixed by capturing real lab traffic and retraining
(`lab/retrain_with_lab_data.py`, `lab/add_infiltration_class.py`, `lab/add_heartbleed_class.py`). The
model now has 9 output classes. Heartbleed's fix rests on only 56 total examples (11 original + 45 lab) -
see the paper's Limitations section.

**The domain-shift problem (the main finding of this project).** A model trained on CIC-IDS2017 scores
99.80% accuracy / 0.925 macro-F1 offline - but when the exact same model was deployed against real
traffic in this lab, it detected almost nothing (macro-F1 0.001). Two causes were found and fixed:
1. A **units mismatch**: CIC-IDS2017 stores duration/inter-arrival-time features in microseconds; the
   live capture tool (Python `cicflowmeter`) reports them in seconds. Off by 1,000,000x.
2. **Genuinely faster flow timing**: even after fixing the units, flows inside a virtualized Docker
   network complete far faster than flows captured over real 2017 Ethernet.

The fix: capture real traffic from this lab, label it, and **fine-tune** the model on a mix of the
original dataset and the lab's own traffic (`lab/retrain_with_lab_data.py`). This recovered live
macro-F1 to 0.909, at a small cost (0.925 → 0.908) to the original benchmark score.

Full write-up with all numbers, citations, and the live end-to-end results: see the companion doc,
or `docs/JOURNAL_NOTES.md` for the outline this was drafted from.

---

## 2. Repository layout

| Path | What it is |
|---|---|
| `Datasets/` | Raw CIC-IDS2017 CSVs (not included - download separately, see step 1 below) |
| `preprocessing/01_clean_preprocess.py` | Cleans, labels, splits CIC-IDS2017 into train/val/test |
| `preprocessing/05_label_own_capture.py` | Labels a lab-captured `flows.csv` by attacker IP, for fine-tuning |
| `data_clean/` | Output of step 1: `train.parquet`, `val.parquet`, `test.parquet`, `features.json`, `cleaning_report.json` |
| `models/02_train.py` | Trains + compares LogisticRegression / DecisionTree / RandomForest / XGBoost |
| `models/` | Output of training: `ids_model.joblib` (offline model), `results.json`, confusion matrices, feature importance |
| `dashboard/03_live_detector.py` | Tails a live `flows.csv`, classifies each new flow, writes `alerts.jsonl` |
| `dashboard/04_arp_mitm_monitor.py` | Separate rule-based ARP-spoofing/MITM detector (CIC-IDS2017 has no MITM traffic to learn from) |
| `lab/docker-compose.yml` | The isolated testbed: victim, sensor, 3 attackers, 1 benign client |
| `lab/victim/` | Vulnerable Flask app + SSH + FTP, weak credentials, for attack targets |
| `lab/attacker/scenarios.py` | The 10 attack scenarios (PortScan, SSH/FTP-Patator, DoS Hulk/slowloris, DDoS, Web Attack, Bot, Infiltration, Heartbleed) |
| `lab/victim/` (stunnel) | Also runs a TLS front-end on :443 (self-signed cert), so the Heartbleed scenario has a real TLS Heartbeat extension to send malformed requests against |
| `lab/sensor/` | The sensor image: runs `cicflowmeter` + the live detector, with 4 patches to the `cicflowmeter` package (see `patch_cicflowmeter.py`) |
| `lab/capture_own_data.sh` | Captures and labels real lab traffic per scenario, into `own_data/*.csv` |
| `lab/retrain_with_lab_data.py` | Fine-tunes the model on `own_data/` + the original training set; outputs `ids_model_finetuned.joblib` |
| `lab/add_infiltration_class.py` | Adds Infiltration back as a model class (36 original rows + lab captures) |
| `lab/add_heartbleed_class.py` | Adds Heartbleed back as a model class (11 original rows + lab captures) |
| `lab/run_experiment.py` | Orchestrates all 7 scenarios against the live lab, logging ground truth |
| `lab/evaluate.py` | Scores `alerts.jsonl` against ground truth: detected / classified / localised / time-to-detect / false alarms |
| `lab/results/` | `flows.csv`, `alerts.jsonl`, `ground_truth.jsonl`, `evaluation.json` from the last run |
| `own_data/*.csv` | Labelled real traffic captured from this lab, used for fine-tuning |
| `test_model.py` | Quick interactive script: loads the deployed model and predicts on real sample rows |
| `docs/JOURNAL_NOTES.md` | Outline used to draft the paper's Methodology/Results sections |
| `docs/IDS_Plain_Language_Guide.docx` / `.pdf` | Plain-language explanation of the project for non-specialists |
| `docs/HOW_TO_RUN_IN_VSCODE.md` | Step-by-step guide to running everything in VS Code |

---

## 3. Reproducing it end to end

### Step 0 - install dependencies
```powershell
pip install -r requirements.txt
```

### Step 1 - clean and split the dataset
Download the 8 CIC-IDS2017 CSVs (the "MachineLearningCSV" release) into `Datasets/`, then:
```powershell
python preprocessing/01_clean_preprocess.py --data-dir Datasets --out-dir data_clean
```
What it does: strips identifier columns (IPs, ports, timestamps - so the model learns behaviour, not
host identity), drops rows with Infinity/duplicates, collapses fine-grained labels into 7 families
(BENIGN, DoS, DDoS, PortScan, BruteForce, WebAttack, Bot), drops classes too small to model
(Infiltration, Heartbleed), and does a 70/15/15 stratified train/val/test split. Writes
`data_clean/cleaning_report.json` with exact row counts at every step.

### Step 2 - train and select a model
```powershell
python models/02_train.py --data-dir data_clean --out-dir models
```
Balances the training set (undersample BENIGN, SMOTE the smallest classes), ranks features by Random
Forest importance and keeps the top 30, then trains and compares Logistic Regression, Decision Tree,
Random Forest, and XGBoost. Picks the best model by **validation** macro-F1 (never the test set, to
keep the final test score honest). Writes `models/ids_model.joblib` and `models/results.json`.

### Step 3 - bring up the live testbed
```powershell
docker compose -f lab/docker-compose.yml up -d --build
```
Builds and starts: `victim` (SSH/FTP/vulnerable web app), `sensor` (captures the victim's own traffic,
classifies it live), `attacker1/2/3`, and `client` (continuous benign background traffic).

### Step 4 - capture real lab traffic and fine-tune (recommended - fixes the domain-shift gap)
```bash
bash lab/capture_own_data.sh          # captures + labels one scenario at a time into own_data/
python lab/retrain_with_lab_data.py   # fine-tunes on own_data/ + the original training set
```
Then point the sensor at the fine-tuned model (already set in `lab/docker-compose.yml`'s
`MODEL_PATH` environment variable) and rebuild:
```powershell
docker compose -f lab/docker-compose.yml up -d --build sensor
```

### Step 5 - run the full experiment and score it
```powershell
python lab/run_experiment.py --scenarios all --duration 60 --gap 20
python lab/evaluate.py
```
`run_experiment.py` runs all 7 attack scenarios against the victim (with the `client` generating
continuous benign traffic throughout) and logs ground truth (attacker IP, victim IP, start/end time).
`evaluate.py` scores every alert against that ground truth and writes `lab/results/evaluation.json`:
was it detected, classified correctly, localised to the right source/victim IP, how long it took, and
how many false alerts fired on benign traffic.

### Step 6 - tear down
```powershell
docker compose -f lab/docker-compose.yml down
```

---

## 4. Testing it yourself, interactively

**Test the model directly on real captured traffic** (no Docker needed, just the model file and
`own_data/`):
```powershell
python test_model.py
```
Loads `models/ids_model_finetuned.joblib`, applies the same column-mapping and unit-rescaling the live
sensor uses, and prints predicted vs. true label for a sample of rows from every `own_data/*.csv` file.

**Trigger a live attack against the running lab and watch it get caught** (testbed must be up - Step 3):
```bash
docker exec idslab-attacker1-1 python3 /opt/scenarios.py PortScan --target victim --duration 25
```
Valid scenario names: `PortScan`, `SSH-Patator`, `FTP-Patator`, `"DoS Hulk"`, `"DoS slowloris"`, `DDoS`
(run from all 3 attacker containers, see `lab/capture_own_data.sh` for the pattern), `"Web Attack"`,
`Bot`, `Infiltration`, `Heartbleed` (needs the victim's TLS port 443, added via `stunnel`).
Wait ~10-15 seconds for the flow to flush, then:
```bash
tail -f lab/results/alerts.jsonl
```
Each line is one alert: timestamp, attack family, confidence, source IP, destination IP/port.

**Watch the sensor's own logs:**
```powershell
docker compose -f lab/docker-compose.yml logs -f sensor
```

---

## 5. Results summary

**Offline (CIC-IDS2017 test set, 334,968 flows):**

| Model | Accuracy | Macro-F1 |
|---|---|---|
| Logistic Regression | 74.6% | 0.403 |
| Decision Tree | 99.78% | 0.903 |
| **Random Forest (chosen)** | **99.80%** | **0.925** |
| XGBoost | 99.78% | 0.892 |

**Domain shift (the offline model, deployed live, unmodified):** macro-F1 0.925 → **0.001** on real
lab traffic.

**After fine-tuning on ~28,700 real lab-captured flows (now across all 9 classes, including the
Bot/Infiltration/Heartbleed follow-up fixes):** macro-F1 on held-out lab traffic **0.001 → 0.909**,
while the original CIC-IDS2017 test score (the 7 classes it can evaluate) only drops **0.925 → 0.908**.

**End-to-end live evaluation**, fine-tuned model, 10 attack scenarios run against the live testbed: all
10 ultimately detected, correctly classified, and correctly localised to both attacker and victim IP
(Bot, Infiltration, and Heartbleed were each missed on first try and required a targeted retrain - see
the accompanying manuscript's Section 4.4); **zero false alerts** on continuous benign traffic; median detection time 11.7 s (range 11.0-22.1 s) in the latest run.

---

## 6. Known issues fixed along the way

The Python `cicflowmeter` 0.5.0 package (used for live capture) shipped with four bugs that would
otherwise have broken live detection; all are patched automatically at image build time by
`lab/sensor/patch_cicflowmeter.py`:
1. A positional-argument bug in `main()` that crashed on startup.
2. A 240-second idle-flush timeout, impractically slow for live detection (lowered to 10s).
3. A crash (`min()` on an empty list) when a flow has packets only in the reverse direction - observed
   under heavy multi-source DDoS traffic, and serious because it silently killed the entire capture
   thread for the rest of the run.
4. A general try/except safety net around the per-packet callback, so any similar future bug drops
   one packet instead of killing the whole sensor.

## 7. Limitations

See the paper's "Limitations and Future Work" section for the full list - in short: small lab scale
(one subnet, one victim), some classes are small in both the original dataset and the lab captures
(Bot, PortScan, the brute-force attacks, and especially Heartbleed at just 56 total examples), per-flow
classification can't fully separate DoS from DDoS, and the operating thresholds (0.80 confidence, 30s
alert cooldown) were set by inspection rather than a formal tuning pass.

## 8. Safety

Attack tooling only ever runs inside the `internal: true` Docker network (`172.30.0.0/24`), which has
no route to the internet or the host LAN. Never point any of this at a network or host you don't own
or have explicit authorization to test.
