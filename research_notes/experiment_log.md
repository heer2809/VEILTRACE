# Experiment Log (Reproducible Runs, Seed = 42)

All experiments below were executed reproducibly via:
```powershell
python -m app.ml.dataset_builder
python -m app.ml.train
```

## Current Run: User-Provided Corpora (Seed = 42)

The root-level `PhiUSIIL_Phishing_URL_Dataset.csv` and `Nazario_5.csv` were imported locally. Four URL records exceeding the parser's 4,096-character limit were excluded; 12 duplicate email subject/body records were removed. The processed dataset checksums and source-label mappings are recorded in [dataset_cards.md](dataset_cards.md). Raw test examples are intentionally omitted from the evaluation report.

### URL Phishing Classification (Domain-Grouped Test Set, `n = 37,577`)

| Selected model | Precision | Recall | F1 | Accuracy | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| LogisticRegression (lexical + character n-grams) | 0.9996 | 0.9937 | 0.9966 | 0.9973 | 0.9989 | 0.9990 |

The confusion counts are TN `22,411`, FP `6`, FN `96`, TP `15,064`. The lexical-only ablation scored F1 `0.9835` / ROC-AUC `0.9926`; the combined feature model scored F1 `0.9966` / ROC-AUC `0.9989`.

### Email Phishing Classification (Stratified Test Set, `n = 458`)

| Selected model | Precision | Recall | F1 | Accuracy | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| LogisticRegression (subject/body TF-IDF) | 0.9957 | 0.9828 | 0.9892 | 0.9891 | 0.9995 | 0.9995 |

The confusion counts are TN `224`, FP `1`, FN `4`, TP `229`. Selection was performed on the validation split across three classifier families and three feature modes; metadata-only features were substantially weaker. The full baseline and ablation results are in `backend/models/evaluation_report.json`.

These scores characterize only the supplied dataset splits and should not be interpreted as expected real-world performance. In particular, verify against independent and time-separated samples.

---

## Historical Run 1: URL Phishing Classification (Fallback Corpus, Held-Out Domain-Grouped Test Set, `n = 732`)

### Baseline Comparison
| Algorithm | Precision | Recall | F1 | Accuracy | ROC-AUC | PR-AUC | Selected |
|---|---:|---:|---:|---:|---:|---:|---|
| LogisticRegression | 0.9627 | 0.9678 | 0.9652 | 0.9645 | 0.9954 | 0.9956 | No |
| RandomForestClassifier | 0.9534 | 0.9866 | 0.9697 | 0.9686 | 0.9972 | 0.9972 | No |
| **GradientBoostingClassifier** | **0.9654** | **0.9732** | **0.9693** | **0.9686** | **0.9961** | **0.9962** | **Yes** |

- **Selected Model Confusion Matrix**: `[[346 TN, 13 FP], [10 FN, 363 TP]]`

### URL Feature-Group Ablation (LogisticRegression, Identical Split)
| Feature Subset | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|
| URL Lexical Features Only (23 features) | 0.9049 | 0.7909 | 0.8441 | 0.9159 |
| URL Char N-gram TF-IDF Only | 0.9573 | 0.9625 | 0.9599 | 0.9863 |
| **Combined (Lexical + Char N-grams)** | **0.9627** | **0.9678** | **0.9652** | **0.9954** |

**Finding**: Combining interpretable lexical features with character n-grams improves ROC-AUC from `0.9159` (lexical-only) and `0.9863` (ngram-only) to `0.9954`.

---

## Historical Run 2: Email Phishing Classification (Fallback Corpus, Held-Out Stratified Test Set, `n = 209`)

### Baseline Comparison
| Algorithm | Precision | Recall | F1 | Accuracy | ROC-AUC | PR-AUC | Selected |
|---|---:|---:|---:|---:|---:|---:|---|
| LogisticRegression | 1.0000 | 0.9831 | 0.9915 | 0.9952 | 1.0000 | 1.0000 | No |
| **RandomForestClassifier** | **1.0000** | **0.9492** | **0.9739** | **0.9856** | **1.0000** | **1.0000** | **Yes** |
| GradientBoostingClassifier | 1.0000 | 0.9492 | 0.9739 | 0.9856 | 0.9829 | 0.9757 | No |

- **Selected Model Confusion Matrix**: `[[150 TN, 0 FP], [3 FN, 56 TP]]`

### Email Feature-Group Ablation (LogisticRegression, Identical Split)
| Feature Subset | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|
| Email Forensic Metadata Only (14 features) | 1.0000 | 0.9831 | 0.9915 | 1.0000 |
| Email Subject+Body TF-IDF Only | 1.0000 | 0.9492 | 0.9739 | 0.9998 |
| **Combined (Text TF-IDF + Forensic Metadata)** | **1.0000** | **0.9831** | **0.9915** | **1.0000** |

*See `limitations.md` for critical corpus-shift interpretation of the email benchmark.*
