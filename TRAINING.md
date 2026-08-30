# Training

## 1. Get the dataset

Download CIC-IDS-2017 from the official source:

**https://cicresearch.ca/CICDataset/CIC-IDS-2017/**

You need the labeled flow CSVs (produced by CICFlowMeter), typically named like:

```
Monday-WorkingHours.pcap_ISCX.csv
Tuesday-WorkingHours.pcap_ISCX.csv
Wednesday-workingHours.pcap_ISCX.csv
Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
Friday-WorkingHours-Morning.pcap_ISCX.csv
Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

Place all of them (or whichever subset you have) into:

```
D:\AI-Hybrid-IDPS\data\raw\
```

Do not commit these files to source control — `data/raw/` is meant to hold your local copy only.

## 2. Prepare the dataset

```powershell
python training\prepare_dataset.py
```

This discovers every `.csv` under `data/raw/`, normalizes CICFlowMeter's inconsistent column names (leading spaces, mixed case) down to the canonical 34-feature schema in `feature_engineering/feature_schema.json`, coerces columns to numeric, drops rows with `inf`/`NaN` (common in `Flow Bytes/s` when duration ≈ 0), drops exact duplicate rows, and caches the result to `data/processed/cic_ids_2017_clean.parquet`.

It prints the row count before/after cleaning and the label distribution — check that the attack labels you expect (`DoS Hulk`, `DDoS`, `Bot`, `FTP-Patator`, `SSH-Patator`, `SQL Injection`, etc.) actually appear.

## 3. Train each detector

```powershell
python training\train_dos.py
python training\train_ddos.py
python training\train_botnet.py
python training\train_bruteforce.py
python training\train_sqli.py
python training\train_anomaly.py
```

Each supervised script (`train_dos.py` etc.):

1. Filters `data/processed/cic_ids_2017_clean.parquet` to BENIGN rows plus rows matching that attack family's label keywords (other attack families are excluded from that detector's training set, so it isn't implicitly trained to call unrelated attacks "benign").
2. Splits into train/val/test (70/15/15, stratified) — duplicates were already removed in step 2, and the scaler and models are fit on the train split only, so nothing about val/test leaks into training.
3. Fits a `StandardScaler` on train only.
4. Trains **both** a `RandomForestClassifier` and a `GradientBoostingClassifier`, evaluates both on the validation split, and keeps whichever has the higher validation F1 — the choice is logged and saved in `metrics.json`, not hardcoded to one algorithm.
5. Evaluates the selected model on the held-out test split (accuracy, precision, recall, F1, ROC-AUC, confusion matrix).
6. Saves `model.joblib`, `preprocessing.joblib` (the scaler), `feature_names.json` (feature list + order + algorithm + version), and `metrics.json` to `models/<name>/`.

`train_anomaly.py` trains an `IsolationForest` on BENIGN traffic only, validates the false-positive rate on held-out benign traffic, and (diagnostically only — not used for training) reports the flag rate on a sample of known attack rows.

**SQL Injection note:** CIC-IDS-2017 has very few SQL Injection samples (dataset-wide, on the order of tens of rows). `train_sqli.py` lowers its minimum-sample threshold accordingly; if you still get a "not enough positive samples" error, check that `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` is present in `data/raw/`.

## 4. Evaluate everything at once

```powershell
python training\evaluate_models.py
```

Prints a consolidated report of every trained detector's metrics without retraining anything.

## 5. Validate the models load correctly

```powershell
python scripts\validate_models.py
```

Loads every model exactly the way the API does at startup and confirms: the model file exists, it loads without error, the feature list exists and matches the canonical 34-feature schema, and preprocessing (scaler) is available. A model only ever reports `loaded: true` if all of this actually succeeds.

## 6. Restart the API

```powershell
python -m uvicorn api.main:app --reload
```

`GET /models` will now report `loaded: true` with real feature counts and metrics for every detector you trained.

## Retraining

Training is fully reproducible: re-running `prepare_dataset.py` + any `train_*.py` script overwrites that detector's artifacts in `models/<name>/` with a fresh model, scaler, and metrics. There's no manual cleanup step required.
