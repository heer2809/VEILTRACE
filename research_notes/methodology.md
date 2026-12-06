# VEILTRACE Research Methodology

## 1. Problem Formulation
VEILTRACE models phishing detection as two distinct binary classification tasks (`0 = legitimate`, `1 = phishing`), complemented by transparent deterministic heuristics and calibrated evidence fusion:

1. **URL Phishing Classification**: Classifies an untrusted HTTP(S) URL string from 23 deterministic lexical/structural features and character n-gram TF-IDF (`char_wb`, n=3..5).
2. **Email Phishing Classification**: Classifies an RFC-5322 email from subject/body word n-gram TF-IDF (`ngram_range=(1, 2)`) combined with 14 forensic header/link/attachment-metadata features.

## 2. Leakage Prevention & Splitting Strategy
- **URL Corpus**:
  - User-provided URL data is parsed offline; records exceeding the parser's 4,096-character limit are excluded and counted in provenance. The source set is not capped or deduplicated.
  - Split into Train (~69%) / Validation (~15%) / Held-out Test (~16%) via **`StratifiedGroupKFold` grouped by `registered_domain`**, guaranteeing zero registered-domain overlap across splits.
  - The fallback URL corpus, used when user-provided files are absent, retains its normalized-URL deduplication and per-domain cap.
- **Email Corpus**:
  - User-provided email fields are converted to records using the same offline-safe parser as inference, then deduplicated by SHA-256 of normalized `(subject + plain_text_body)` prior to splitting.
  - Stratified 70% Train / 15% Validation / 15% Held-out Test split (`random_state=42`).

## 3. In-Pipeline Preprocessing & Model Selection
All feature scalers (`StandardScaler`) and text/character vectorizers (`TfidfVectorizer`) reside inside `sklearn.pipeline.Pipeline` / `FeatureUnion` objects and are fitted **exclusively** on training folds. Candidate classical model families are:
- `LogisticRegression` (`class_weight="balanced"`, `C=1.5`)
- `RandomForestClassifier` (`n_estimators=180`, `max_depth=18`, `class_weight="balanced"`)
- `GradientBoostingClassifier` (`n_estimators=140`, `learning_rate=0.08`, `max_depth=4`)

For URL corpora with at least 50,000 rows, only sparse `LogisticRegression` is fit to avoid the substantially higher resource cost of tree ensembles on large character n-gram matrices; smaller URL corpora retain all three candidates. Email model selection evaluates all three classifier families across combined, text-only, and structured-only feature modes. Selection uses validation F1 and PR-AUC (`0.5 * F1 + 0.5 * PR-AUC`); the held-out test set is not used to select the model.

## 4. Explainability & Risk Separation
- **Tree models** (`RandomForestClassifier`, `GradientBoostingClassifier`) use `shap.TreeExplainer` over the transformed feature vector.
- **Linear models** (`LogisticRegression`) use exact Linear SHAP log-odds attribution $w_i (x_i - \mathbb{E}[x_i])$.
- ML confidence ($p \in [0, 1]$), heuristic rule scores ($[0, 100]$), external reputation (when configured), and final aggregated risk ($[0, 100]$) are always stored and displayed separately.
