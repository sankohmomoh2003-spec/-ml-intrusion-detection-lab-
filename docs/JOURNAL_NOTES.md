# Journal notes (append as you go)
Keep one entry per experiment: date, config (threshold, model, features), result table from `lab/results/evaluation.json`, observations.

## Sections the paper will need
1. Intro / threat model   2. Related work   3. Dataset & cleaning (`data_clean/cleaning_report.json`)
4. Models & metrics (`models/results.json`, confusion matrices)   5. Lab architecture (diagram in README)
6. Live evaluation (detect rate, class accuracy, localisation, time-to-detect, false alarms)
7. Domain-shift analysis: offline test vs live lab, before/after fine-tuning on own flows   8. Limitations (MITM not in dataset, Infiltration/Heartbleed dropped, small lab)

## Decisions already made (cite these)
- Dropped Flow ID / IPs / ports / timestamp, and Destination Port by default (shortcut features).
- Split BEFORE balancing; undersample BENIGN, SMOTE minorities on train only; model chosen on validation, not test.
- Labels collapsed to families: DoS, DDoS, PortScan, BruteForce, WebAttack, Bot, BENIGN.
