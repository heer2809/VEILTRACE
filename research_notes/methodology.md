# VEILTRACE Research Methodology

## 1. Problem Formulation
VEILTRACE models phishing detection as two distinct binary classification tasks (`0 = legitimate`, `1 = phishing`), complemented by transparent deterministic heuristics and calibrated evidence fusion:

1. **URL Phishing Classification**: Classifies an untrusted HTTP(S) URL string from 23 deterministic lexical/structural features and character n-gram TF-IDF (`char_wb`, n=3..5).
2. **Email Phishing Classification**: Classifies an RFC-5322 email from subject/body word n-gram TF-IDF (`ngram_range=(1, 2)`) combined with 14 forensic header/link/attachment-metadata features.

## 2. Leakage Prevention & Splitting Strategy
- **URL Corpus**:
  - Deduplicated by normalized URL string.
  - Capped at at most 2 URLs per `registered_domain` to prevent popular campaign hosts or top-ranked domains from dominating gradient updates.
  - Split into Train (~67%) / Validation (~16%) / Held-out Test (~17%) via **`StratifiedGroupKFold` grouped by `registered_domain`**, guaranteeing zero registered-domain overlap across splits.
- **Email Corpus**:
  - Deduplicated via SHA-256 of normalized `(subject + plain_text_body)` prior to splitting.
  - Stratified 70% Train / 15% Validation / 15% Held-out Test split (`random_state=42`).

## 3. In-Pipeline Preprocessing & Model Selection
All feature scalers (`StandardScaler`) and text/character vectorizers (`TfidfVectorizer`) reside inside `sklearn.pipeline.Pipeline` / `FeatureUnion` objects and are fitted **exclusively** on training folds. Three interpretable/classical families are benchmarked per task:
- `LogisticRegression` (`class_weight="balanced"`, `C=1.5`)
- `RandomForestClassifier` (`n_estimators=180`, `max_depth=18`, `class_weight="balanced"`)
- `GradientBoostingClassifier` (`n_estimators=140`, `learning_rate=0.08`, `max_depth=4`)

Model selection uses validation F1 and PR-AUC (`0.5 * F1 + 0.5 * PR-AUC`). The held-out test set is evaluated once after selection.

## 4. Explainability & Risk Separation
- **Tree models** (`RandomForestClassifier`, `GradientBoostingClassifier`) use `shap.TreeExplainer` over the transformed feature vector.
- **Linear models** (`LogisticRegression`) use exact Linear SHAP log-odds attribution $w_i (x_i - \mathbb{E}[x_i])$.
- ML confidence ($p \in [0, 1]$), heuristic rule scores ($[0, 100]$), external reputation (when configured), and final aggregated risk ($[0, 100]$) are always stored and displayed separately.
