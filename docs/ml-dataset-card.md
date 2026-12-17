# ML Dataset Card — SafeSocial AI Baseline Text Classifier

## 1. Purpose & Scope
Binary text classification (`SCAM` vs. `SAFE`) focused on everyday digital-safety scenarios:
- Fake recruitment / paid internship scams
- Phishing & credential/OTP/KYC lures
- Prize/lottery, crypto, and impersonation scams
- Legitimate job/interview communications, bank/order alerts, and everyday messages

## 2. Current Dataset (`ai-service/data/scam_samples.csv`)
- **Size:** 120 curated seed samples (60 `SCAM`, 60 `SAFE`) across multiple categories.
- **License / Provenance:** Original synthetic/curated educational examples authored for SafeSocial AI reproducible baseline development and CI testing.
- **Scaling Path:** The training pipeline (`ai-service/ml/train_baseline.py`) accepts any CSV with `(text, label)` columns, allowing direct drop-in of larger public datasets (e.g., UCI SMS Spam Collection, Kaggle Fake Job Postings) without changing the evaluation or leakage-prevention logic.

## 3. Data Splitting & Leakage Prevention
- Texts are whitespace-normalized and **deduplicated prior to splitting** so identical messages cannot appear in both training and test sets.
- Stratified split: **70% Train / 15% Validation / 15% Test** (`random_state=42`).

## 4. Known Limitations
- Small seed dataset size means rare slang, regional languages, and novel scam templates may have higher uncertainty.
- Legitimate messages mentioning words like `"OTP"` or `"interview"` can trigger false positives if context is ignored—hence false-positive analysis is explicitly tracked and the Explainable Risk Engine (Day 8) combines ML output with URL/rule signals and uncertainty flags.
