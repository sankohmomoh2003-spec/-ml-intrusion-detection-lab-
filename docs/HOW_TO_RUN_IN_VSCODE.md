# How to run this project in VS Code (Windows)

Tested on Windows 10, Python 3.14, scikit-learn 1.10.0, Docker Desktop. Commands are PowerShell.

## 0. Install once
| Tool | Why | Check |
|---|---|---|
| [VS Code](https://code.visualstudio.com/) + extensions **Python**, **Jupyter**, **Docker** (Microsoft) | editor | |
| [Python 3.12+](https://www.python.org/downloads/) (tick *Add to PATH*) | runs the code | `python --version` |
| [Git](https://git-scm.com/) | clone / push | `git --version` |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | live attack lab only (steps 6-8) | `docker version` |

The offline steps (1-5) need only Python. Plan for **8 GB+ free RAM** when training and when running the lab.

## 1. Get the code and open it
```powershell
git clone https://github.com/sankohmomoh2003-spec/<REPO-NAME>.git
cd <REPO-NAME>
code .
```
Open the folder with **File > Open Folder** so that VS Code's workspace root is the repo root (the folder containing `README.md`, `preprocessing/`, `models/`, `lab/`).

## 2. Create the virtual environment and install packages
In VS Code press **Ctrl+`** to open a terminal:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```
If activation is blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then retry.
If pip drops the connection on a slow network: `pip install --retries 10 --timeout 60 -r requirements.txt`.

Then **Ctrl+Shift+P > Python: Select Interpreter > `.venv`**. (`.vscode/settings.json` already points to it.)

## 3. Download the dataset (not in the repo, ~1.1 GB)
Download the **CIC-IDS2017 "MachineLearningCSV"** files from the Canadian Institute for Cybersecurity and put the 8 CSVs in a `Datasets/` folder at the repo root.

## 4. Run the pipeline
Easiest: **Run and Debug** (Ctrl+Shift+D), pick a configuration from the drop-down, press **F5**:

| Config | What it does | Time |
|---|---|---|
| 1. Clean + split dataset | writes `data_clean/` (train/val/test) | a few minutes |
| 2. Train models | trains 4 models, saves `models/ids_model.joblib` | ~10 min (measured: ~6 min of model fitting) |
| 3. Fine-tune on lab data | writes `models/ids_model_finetuned.joblib` (needs `own_data/`, included) | a few minutes |
| 4. Test model on lab samples | prints predicted vs true family | seconds |
| 5. Score lab experiment | scores `lab/results/alerts.jsonl` against ground truth | seconds |

Or from the terminal (repo root):
```powershell
python preprocessing/01_clean_preprocess.py --data-dir Datasets --out-dir data_clean
python models/02_train.py --data-dir data_clean --out-dir models --top-k 30
python lab/retrain_with_lab_data.py
python test_model.py
```
You can also open `notebooks/03_Training.ipynb`, choose the `.venv` kernel and **Run All**.

> Trained models are not stored in Git (80-130 MB each), so run steps 1-2 and the fine-tune once to create them. Expect `test_model.py` to fail with "No such file" until `models/ids_model_finetuned.joblib` exists.

## 5. Replay saved flows through the detector (no Docker)
```powershell
python dashboard/03_live_detector.py --flows lab/results/flows.csv --model models/ids_model_finetuned.joblib --alert-log replay_alerts.jsonl --from-start
```
Press **Ctrl+C** to stop (it follows the file forever). Note: alert timestamps are replay time, so `evaluate.py` cannot score a replay.

## 6. Start the live attack lab (Docker Desktop must be running)
```powershell
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml ps
```
The first build downloads several hundred MB. The sensor image pins the same scikit-learn version as `requirements.txt` (`lab/sensor/requirements.txt`) - **if you change one, change the other and rebuild**, or the sensor cannot load the model.

## 7. Run the 10-attack experiment and score it
```powershell
python lab/run_experiment.py --scenarios all --duration 60 --gap 20   # ~15 min
python lab/evaluate.py
```
Watch alerts live in a second terminal:
```powershell
Get-Content lab/results/alerts.jsonl -Wait
```
This **overwrites** `lab/results/ground_truth.jsonl`, `alerts.jsonl` and `evaluation.json`; copy them first if you want to keep an earlier run.

## 8. Shut down
```powershell
docker compose -f lab/docker-compose.yml down
```

## Troubleshooting
| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: numpy` | the `.venv` is not selected/activated, or step 2 was skipped |
| `InconsistentVersionWarning` / `__cinit__() takes exactly N positional arguments` | model saved with a different scikit-learn than is installed - retrain, or install the matching version |
| `the following arguments are required: --data-dir` | pass `--data-dir Datasets` (use the launch configs) |
| Docker: `cannot find the file specified ... dockerDesktopLinuxEngine` | start Docker Desktop and wait for the engine to be ready |
| Sensor container keeps restarting | `docker compose -f lab/docker-compose.yml logs sensor` - usually the version mismatch above |
| `flows.csv` is empty right after start | normal: the exporter writes the header only after the first flow ends |
| Process killed / out of memory | close other programs; training ~1.5M rows and Docker both need several GB |

## Safety
The attacks run only inside an isolated Docker network with no internet or LAN access. Never aim them at a system you do not own or are not authorised to test.
