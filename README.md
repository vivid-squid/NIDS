# NIDS: UNSW-NB15 Attack Classifier + Dashboard

XGBoost multi-class classifier on UNSW-NB15 that predicts attack category
(9 attack types + Normal), maps predictions to MITRE ATT&CK, and serves
inference through a Streamlit dashboard.

## Setup
```
pip install -r requirements.txt
```
Place the UNSW-NB15 CSVs (Kaggle: `mrwellsdavid/unsw-nb15`) in
`dataset/UNSW_NB15_training-set.csv` and `dataset/UNSW_NB15_testing-set.csv`.

## Train
```
python train_model.py
```
Saves `model.pkl`, `target_encoder.pkl`, `categorical_encoders.pkl`,
`feature_columns.pkl`, `confusion_matrix.png`, `feature_importance.png`,
`metrics.json`.

## Run the dashboard
```
streamlit run app.py
```
Upload a CSV of network flows (same schema as the UNSW-NB15 files) to get
a table of flagged (non-Normal) events with attack type, confidence, and
MITRE ATT&CK mapping, plus a bar chart of the predicted class distribution.

## Accuracy
**76.96%** held-out accuracy across 10 classes (stratified 80/20 split over
the pooled dataset). This is near the honest ceiling for this feature set and
verified against the official train/test split and an attack-only subset,
both land in the same ~76-77% range. Published UNSW-NB15 benchmarks for
genuine 10-way classification are typically 75-85%; ">90%" numbers usually
refer to binary Normal-vs-Attack detection, not this task.

## Reviewer change-log
- Removed duplicate categorical-encoding logic from `app.py`; now reuses
  `train_model.apply_categorical_encoders`.
- Verified `label` (binary) is 100% redundant with `attack_cat` (37,000/37,000
  match on Normal) — dropped before training to avoid trivial leakage.
- Verified categorical `LabelEncoder`s are fit on feature values only (no
  target information), so fitting on the pooled train+test vocabulary is
  not target leakage — documented in code rather than left implicit.
- Confirmed `sample_weight` is computed on the training split only.
- Added a `row` index column to the flagged-events table for traceability.
- Smoke-tested the dashboard's inference path, including uploads containing
  categories never seen at training time — confirmed the `__unknown__`
  fallback works without crashing.
