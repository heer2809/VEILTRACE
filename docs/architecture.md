# VEILTRACE — System Architecture & Engineering Specification

**Full Name:** Verifiable Email & Internet Link Intelligence  
**Tagline:** *Uncover deception. Trace digital threats. Explain every decision.*

---

## 1. High-Level Architecture

VEILTRACE separates untrusted input ingestion, deterministic parsing/heuristics, machine learning inference, explainability, bounded network intelligence, persistence, and presentation into isolated, testable modules.

```mermaid
flowchart TB
    subgraph Frontend["Frontend (React + TypeScript + Tailwind CSS)"]
        UI_CMD["Command Center"]
        UI_EMAIL["Email Forensics"]
        UI_URL["URL Investigation"]
        UI_DOM["Domain Intelligence"]
        UI_XAI["Explainable AI"]
        UI_EXP["Threat Explorer"]
        UI_LAB["Awareness Lab"]
        UI_RES["Research & Eval"]
        UI_REP["Reports"]
        UI_SET["Settings & Health"]
    end

    subgraph API["FastAPI REST Layer (/api/v1)"]
        R_HEALTH["/health"]
        R_DASH["/dashboard/summary"]
        R_ANALYZE["/analyze/url, /analyze/email, /analyze/email/upload"]
        R_INV["/investigations, /indicators"]
        R_DOM["/domain/inspect"]
        R_ML["/model/info, /model/metrics, /explain/{id}"]
        R_REP["/reports, /reports/generate"]
        R_LAB["/awareness/*"]
        R_SET["/settings/*"]
    end

    subgraph Core["Analysis & Intelligence Engine"]
        URL_MOD["url_analysis\n(parser, heuristics, SSRF-safe redirect tracer)"]
        EMAIL_MOD["email_analysis\n(.eml parser, header auth, mismatch & language rules)"]
        DOM_MOD["domain_intelligence\n(DNS, TLS cert, RDAP, optional external API adapters)"]
        ML_MOD["ml\n(scikit-learn pipelines: URL & Email classifiers)"]
        XAI_MOD["explainability\n(SHAP / linear & tree contributions + token weights)"]
        RISK_MOD["core/risk_engine.py\n(configurable evidence fusion)"]
        REP_MOD["reporting/generator.py\n(ReportLab PDF + CSV export)"]
    end

    subgraph Storage["Persistence & Artifacts"]
        DB[("SQLite (SQLAlchemy ORM)\ninvestigations, indicators, analysis_results,\nmodel_versions, dataset_versions, reports,\nawareness_quiz_results, audit_events")]
        MODELS["backend/models/\nJoblib artifacts + metadata JSON"]
        DATA["backend/data/\nraw/ & processed/ datasets + dataset cards"]
    end

    Frontend -->|HTTP/JSON| API
    API --> Core
    Core --> Storage
```

---

## 2. Project Folder Structure

```text
VEILTRACE/
├── README.md
├── .gitignore
├── .env.example
├── docs/
│   └── architecture.md
├── research_notes/
│   ├── methodology.md
│   ├── dataset_cards.md
│   ├── experiment_log.md
│   └── limitations.md
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/v1/
│   │   ├── core/
│   │   ├── schemas/
│   │   ├── database/
│   │   ├── services/
│   │   ├── ml/
│   │   ├── email_analysis/
│   │   ├── url_analysis/
│   │   ├── domain_intelligence/
│   │   ├── explainability/
│   │   └── reporting/
│   ├── models/
│   ├── data/
│   │   ├── raw/
│   │   └── processed/
│   ├── tests/
│   └── requirements.txt
└── frontend/
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── index.html
    └── src/
```

---

## 3. Dependencies & Purposes

### Backend (Python 3.11+)
| Package | Purpose |
|---|---|
| `fastapi` | Typed async REST API framework with OpenAPI docs |
| `uvicorn` | ASGI server for FastAPI |
| `pydantic`, `pydantic-settings` | Request/response validation and environment configuration |
| `sqlalchemy` | Clean relational DB abstraction (SQLite locally, migration-ready) |
| `pandas`, `numpy` | Tabular data processing, dataset curation, numeric feature matrices |
| `scikit-learn` | Preprocessing pipelines, TF-IDF vectorization, Logistic Regression, Random Forest, HistGradientBoosting/GradientBoosting, evaluation metrics |
| `shap` | Tree/Linear SHAP feature contribution explanations |
| `joblib` | Deterministic serialization of fitted ML pipelines |
| `tldextract` | Accurate public-suffix-aware domain / subdomain parsing |
| `dnspython` | Safe DNS record resolution (A, AAAA, MX, TXT/SPF/DMARC, NS) |
| `httpx` | Controlled, SSRF-guarded HTTP requests with strict timeouts & redirect limits |
| `reportlab` | Programmatic PDF investigation report generation |
| `python-multipart` | `.eml` multipart file upload handling |
| `pytest` | Automated unit, API, ML, and security test suite |

### Frontend (React + TypeScript)
| Package | Purpose |
|---|---|
| `react`, `react-dom` | Component-based UI runtime |
| `typescript` | Strict static typing aligned with backend OpenAPI schemas |
| `vite` | Fast dev server and production bundler |
| `tailwindcss` | Utility-first dark cyber-intelligence styling system |
| `lucide-react` | Crisp technical iconography |
| `recharts` | Data-driven charts (detection trends, ROC/PR curves, feature importance, distributions) |
| `react-router-dom` | Multi-view navigation across all 10 platform modules |

---

## 4. API Contracts (`/api/v1`)

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Service liveness, DB connectivity, loaded ML models, uptime |
| `GET` | `/api/v1/dashboard/summary` | Real aggregate counts, trends, threat categories, recent activity |
| `POST` | `/api/v1/analyze/url` | Parse URL, extract lexical/heuristic evidence, run ML + explainability, compute risk, persist investigation |
| `POST` | `/api/v1/analyze/email` | Parse raw email text, analyze headers/links/language, run ML + explainability, persist investigation |
| `POST` | `/api/v1/analyze/email/upload` | Validate & parse `.eml` upload (size/MIME checked, never executed) |
| `GET` | `/api/v1/investigations` | Paginated, filterable list of stored investigations |
| `GET` | `/api/v1/investigations/{id}` | Full case detail including indicators, analysis results, risk breakdown |
| `DELETE` | `/api/v1/investigations/{id}` | Privacy-preserving deletion of an investigation & its indicators |
| `GET` | `/api/v1/indicators` | Searchable indicator explorer + local relationship graph edges |
| `POST` | `/api/v1/domain/inspect` | Safe, explicit-action DNS, TLS, RDAP, and optional external reputation lookup |
| `GET` | `/api/v1/model/metrics` | Held-out evaluation metrics, confusion matrix, ROC/PR curve points, threshold analysis, ablations |
| `GET` | `/api/v1/model/info` | Active model versions, dataset provenance, global feature importance |
| `GET` | `/api/v1/explain/{id}` | Per-investigation ML explanation, feature contributions, and separate heuristic evidence |
| `GET` | `/api/v1/reports` | List generated report metadata records |
| `POST` | `/api/v1/reports/generate` | Generate & stream/store PDF or CSV case report |
| `GET` | `/api/v1/awareness/scenarios` | Curated synthetic educational phishing/legitimate scenarios & quizzes |
| `POST` | `/api/v1/awareness/submit` | Grade quiz submission and persist learning metrics |
| `GET` / `PUT` | `/api/v1/settings` | Privacy retention settings, risk engine weights, optional API key status (redacted) |
| `POST` | `/api/v1/settings/purge` | Purge expired or all stored investigation content per retention policy |

---

## 5. Database Entities (SQLite via SQLAlchemy)

1. **`investigations`**: `id`, `case_ref`, `target_type` (`url` | `email`), `target_summary`, `subject_or_domain`, `raw_content_redacted`, `store_raw_content`, `status`, `created_at`, `expires_at`
2. **`extracted_indicators`**: `id`, `investigation_id`, `indicator_type` (`url`, `domain`, `ip`, `email_address`, `attachment_meta`, `header_signal`), `value`, `normalized_value`, `source_provenance`, `risk_hint`, `created_at`
3. **`analysis_results`**: `id`, `investigation_id`, `model_version_id`, `ml_label`, `ml_confidence`, `ml_available`, `heuristic_score`, `external_reputation_status`, `external_reputation_score`, `final_risk_score`, `risk_level`, `evidence_json`, `explanation_json`, `limitations_json`, `created_at`
4. **`model_versions`**: `id`, `name`, `task_type` (`url` | `email`), `algorithm`, `version_tag`, `dataset_version_id`, `params_json`, `metrics_json`, `artifact_path`, `is_active`, `trained_at`
5. **`dataset_versions`**: `id`, `name`, `source`, `license_info`, `record_count`, `class_distribution_json`, `sha256_hash`, `collected_at`, `notes`
6. **`reports`**: `id`, `investigation_id`, `report_format` (`pdf` | `csv`), `file_name`, `file_path`, `model_version_tag`, `generated_at`
7. **`awareness_quiz_results`**: `id`, `scenario_id`, `selected_answer`, `is_correct`, `score_delta`, `submitted_at`
8. **`audit_events`**: `id`, `event_type`, `resource_type`, `resource_id`, `summary`, `created_at` (never stores secrets or raw email bodies)

---

## 6. ML Data Schema & Evaluation Methodology

### URL Classification Schema
- **Target**: `label` (`0` = legitimate, `1` = phishing)
- **Structured Lexical Features**: `url_length`, `hostname_length`, `path_length`, `query_length`, `subdomain_count`, `dot_count`, `hyphen_count`, `underscore_count`, `slash_count`, `question_mark_count`, `equal_count`, `at_symbol_count`, `percent_encoding_count`, `digit_ratio`, `has_ip_hostname`, `is_https`, `suspicious_tld_flag`, `punycode_flag`, `has_port`, `brand_keyword_in_subdomain_or_path`, `shortener_domain_flag`, `hostname_entropy`
- **Char N-gram TF-IDF** (inside pipeline): `TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=1500)` on normalized URL string for combined lexical+ngram ablation.

### Email Classification Schema
- **Target**: `label` (`0` = legitimate, `1` = phishing)
- **Text Input**: `subject` + normalized plain-text `body` (HTML tags stripped safely) via `TfidfVectorizer(ngram_range=(1, 2), max_features=3000, sublinear_tf=True)`.
- **Structured Email Features**: `url_count`, `has_ip_url`, `sender_reply_to_mismatch`, `urgency_keyword_count`, `credential_keyword_count`, `financial_keyword_count`, `uppercase_ratio`, `exclamation_count`, `html_part_present`, `suspicious_attachment_ext_count`, `auth_spf_fail`, `auth_dmarc_fail`.

### Evaluation Methodology
- Exact-URL / text-hash deduplication + domain-grouped / near-duplicate checks prior to splitting.
- Stratified 70% train / 15% validation / 15% held-out test split with fixed random seed (`42`).
- Preprocessing (`StandardScaler`, `TfidfVectorizer`) fit strictly on training folds inside `sklearn.pipeline.Pipeline`.
- Models compared: `LogisticRegression`, `RandomForestClassifier`, `HistGradientBoostingClassifier` (or `GradientBoostingClassifier`).
- Metrics computed exclusively on held-out test set: Precision, Recall, F1, Accuracy, Confusion Matrix, ROC-AUC, PR-AUC, threshold sweep (`0.20` to `0.90`), plus False Positive / False Negative error analysis and feature-group ablation.

---

## 7. Local vs External Capabilities Matrix

| Capability | Execution Mode | Requirements / Constraints |
|---|---|---|
| URL parsing, lexical feature extraction, obfuscation & lookalike detection | **100% Local** | Deterministic Python (`urllib`, `tldextract`, `math`) |
| Safe redirect chain tracing (explicit user trigger) | **Local + Controlled Outbound HTTP** | SSRF-guarded (`ipaddress` private/loopback/link-local blocklist), max 5 hops, 5s timeout, 256KB body cap |
| `.eml` & raw email header/body/attachment-metadata parsing | **100% Local** | Standard `email` stdlib; zero macro/HTML execution |
| ML inference & SHAP / feature-contribution XAI | **100% Local** | Pre-built/trained local scikit-learn + SHAP artifacts |
| DNS lookup (A, AAAA, MX, TXT/SPF/DMARC, NS) | **Local Query to System/Configured DNS** | Fails gracefully to `unavailable` when offline or unresolvable |
| TLS certificate inspection | **Direct Socket Handshake (SSRF-guarded)** | Public IP check before TLS connect; 5s timeout; returns `unavailable` if unreachable |
| Domain registration age / RDAP | **Optional Public RDAP Query** | Clearly labeled `unavailable` if network/RDAP is blocked or rate-limited; never fabricated |
| External Threat Intelligence (VirusTotal / AbuseIPDB / URLhaus) | **Optional External API Adapters** | Inactive unless valid API key configured in `.env` / Settings; clearly marked `not_configured` |
| PDF & CSV Investigation Reports | **100% Local** | Generated via ReportLab & Python `csv` |
