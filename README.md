# VEILTRACE — Verifiable Email & Internet Link Intelligence

> **Uncover deception. Trace digital threats. Explain every decision.**

VEILTRACE is an AI-powered phishing intelligence and cybersecurity investigation platform designed to identify, analyse, and explain suspicious emails and URLs. It combines machine learning, explainable AI, email forensics, and URL intelligence to help users understand potential phishing threats through evidence-based analysis.

Unlike conventional phishing detection tools that simply classify content as malicious or legitimate, VEILTRACE aims to provide transparent explanations of suspicious indicators, model predictions, and risk assessments.

## Key Features

- **Email Forensics:** Analyse email content, sender information, headers, reply-to mismatches, and embedded URLs.
- **URL Intelligence:** Examine URL structures, suspicious patterns, hostname characteristics, and potential phishing indicators.
- **AI-Powered Detection:** Apply machine learning techniques to classify phishing and legitimate emails and URLs.
- **Explainable AI:** Interpret model predictions using feature contributions and explainability techniques.
- **Domain Intelligence:** Investigate available domain and DNS indicators and optional threat-intelligence information.
- **Evidence-Based Risk Assessment:** Combine model predictions, suspicious indicators, and available intelligence into transparent risk assessments.
- **Phishing Awareness Lab:** Provide safe educational phishing scenarios and interactive awareness exercises.
- **Threat Investigation Dashboard:** Visualise investigation results, detection trends, threat indicators, and model performance.
- **Security Reporting:** Generate investigation summaries and downloadable reports.

## Technology Stack

- Python
- FastAPI
- React
- TypeScript
- Tailwind CSS
- Scikit-learn
- Pandas & NumPy
- SHAP (where compatible with the selected models)
- SQLite
- Recharts

## Project Objectives

1. Develop an intelligent approach to phishing email and URL detection.
2. Explore the application of machine learning in cybersecurity threat intelligence.
3. Improve transparency and interpretability of automated phishing classification.
4. Investigate suspicious indicators through structured email and URL analysis.
5. Build a privacy-aware and user-friendly cybersecurity investigation platform.
6. Evaluate detection performance through reproducible experiments and documented datasets.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React + TypeScript + Tailwind UI\n(10 Intelligence Views)"] -->|REST / JSON| API["FastAPI v1 Layer"]
    API --> URL["URL Analysis\n(Lexical Parser, Heuristics,\nSSRF-Safe Redirect Tracer)"]
    API --> EMAIL["Email Forensics\n(RFC-5322 / .eml Parser,\nAuth Header & Lure Rules)"]
    API --> DOM["Domain Intelligence\n(DNS, TLS Handshake, RDAP,\nOptional API Adapters)"]
    API --> ML["ML Inference & SHAP\n(GradientBoosting URL,\nRandomForest Email)"]
    URL & EMAIL & DOM & ML --> RISK["Configurable Risk Engine\n(ML + Heuristics + Reputation)"]
    RISK --> DB[("SQLite via SQLAlchemy\n8 Core Tables + Settings")]
    DB --> REP["ReportLab PDF & CSV\nCase Reports"]
```

For detailed API contracts, database entities, and ML schemas, see [docs/architecture.md](docs/architecture.md).

---

## Core Capabilities

| Module | Local / Offline Execution | Network / Optional External API |
|---|---|---|
| **Intelligence Command Center** | 100% Local DB telemetry | — |
| **Email Forensics** | 100% Local RFC-5322 / `.eml` parser, zero execution | — |
| **URL Investigation** | 100% Local lexical parsing & rules | Opt-in SSRF-guarded redirect trace (max 5 hops, 5s timeout) |
| **Domain Intelligence** | SSRF validation | Live DNS (`dnspython`), TLS handshake metadata, public RDAP; VirusTotal / URLhaus / AbuseIPDB adapters (inactive unless keys configured) |
| **Explainable AI** | 100% Local SHAP `TreeExplainer` / Linear SHAP + global importance | — |
| **Threat Intelligence Explorer** | 100% Local indicator search & relationship graph | — |
| **Awareness Lab** | 100% Local fictional educational drills (no outbound mail) | — |
| **Research & Model Evaluation** | Reproducible train/val/test evaluation & JSON export | Public dataset download script |
| **Investigation Reports** | 100% Local ReportLab PDF & CSV exports | — |

---

## Installation & Setup

### Prerequisites
- Python **3.11+**
- Node.js **20+** & npm

### 1. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` if you wish to customize retention defaults or add optional external threat-intelligence API keys:
```powershell
copy ..\.env.example ..\.env
```

### 2. Reproducible Dataset Preparation & ML Training
```powershell
# From repository root (uses the two local CSVs below when both are present; otherwise downloads fallback corpora)
$env:PYTHONPATH="backend"
backend\.venv\Scripts\python.exe -m app.ml.dataset_builder

# Train/evaluate both phishing classifiers and register model/data provenance in SQLite
backend\.venv\Scripts\python.exe -m app.ml.train
```

### 3. Run the Application
Terminal 1 (FastAPI Backend on port `8000`):
```powershell
$env:PYTHONPATH="backend"
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Terminal 2 (React Frontend on port `5173`):
```powershell
npm --prefix frontend install
npm --prefix frontend run dev
```

If the backend is listening on a non-default port, set its proxy target before starting Vite:
```powershell
$env:VITE_API_PROXY_TARGET="http://127.0.0.1:8001"
npm --prefix frontend run dev -- --port 5174
```

Open `http://localhost:5173` in your browser (API docs available at `http://127.0.0.1:8000/docs`).

---

## Datasets & Reproducible Model Evaluation

All datasets are documented with source, license, SHA-256 checksum, and split methodology in [research_notes/dataset_cards.md](research_notes/dataset_cards.md) and [research_notes/methodology.md](research_notes/methodology.md).
When both `PhiUSIIL_Phishing_URL_Dataset.csv` and `Nazario_5.csv` are present in the repository root, dataset preparation uses them locally and does not download fallback corpora. The import records source-file hashes, rejects invalid labels/URLs, normalizes labels and email features, and writes canonical processed data under `backend/data/processed/`. The source files are user-provided; confirm their redistribution terms before sharing them.

### Observed Held-Out Evaluation Results (Seed = `42`)

| Task | Selected Model | Split Strategy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---|---|---|---:|---:|---:|---:|---:|
| **URL Classification** (`n=235,791`, test `n=37,577`) | `LogisticRegression` (lexical + character n-grams) | `StratifiedGroupKFold` by `registered_domain` | 0.9996 | 0.9937 | 0.9966 | 0.9989 | 0.9990 |
| **Email Classification** (`n=3,053`, test `n=458`) | `LogisticRegression` (subject/body TF-IDF) | Stratified 70/15/15 after deduplication | 0.9957 | 0.9828 | 0.9892 | 0.9995 | 0.9995 |

These are results on held-out portions of the supplied datasets, not a guarantee of production performance. Validate against independent, preferably time-separated data before operational use.

Full baseline comparisons, feature-group ablation experiments, and threshold sweeps are recorded in [research_notes/experiment_log.md](research_notes/experiment_log.md).

---

## API Reference

- `GET /health` — Service liveness, SQLite connectivity, loaded model status
- `GET /api/v1/dashboard/summary` — Aggregate metrics, trends, categories, audit activity
- `POST /api/v1/analyze/url` — Lexical decomposition, heuristics, optional safe redirect trace, ML + SHAP
- `POST /api/v1/analyze/email` — Raw email text forensic parsing, ML + SHAP
- `POST /api/v1/analyze/email/upload` — Validated `.eml`/`.txt` upload (<= 5 MB, executable signatures rejected)
- `GET /api/v1/investigations` & `GET /api/v1/investigations/{id}` & `DELETE /api/v1/investigations/{id}`
- `GET /api/v1/indicators` — Indicator search, provenance filters, and local relationship graph
- `POST /api/v1/domain/inspect` — DNS, TLS certificate, RDAP age, optional external reputation
- `GET /api/v1/model/info` & `GET /api/v1/model/metrics`
- `GET /api/v1/explain/{id}` — Per-investigation XAI attribution and risk breakdown
- `GET /api/v1/awareness/scenarios` & `POST /api/v1/awareness/submit`
- `GET /api/v1/reports` & `POST /api/v1/reports/generate` & `GET /api/v1/reports/{id}/download`
- `GET / PUT /api/v1/settings` & `POST /api/v1/settings/purge`

---

## Security & Privacy Design

- **Zero Execution**: Untrusted email HTML is stripped (`strip_html_safely`); attachments are inspected as metadata only; submitted URLs are never visited from the user's browser.
- **SSRF Guardrails**: `validate_outbound_url_ssrf` resolves hostnames and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, and `.local`/`.internal` hosts prior to every HTTP redirect hop and TLS socket handshake.
- **Upload Validation**: `.eml` uploads are capped at 5 MB and checked for null bytes and PE/ELF/PDF/ZIP/OLE2 magic bytes.
- **Privacy Controls**: Raw email previews are disabled by default (`DEFAULT_STORE_RAW_EMAIL=false`), log filters scrub API keys/Bearer tokens, and users can delete individual cases or purge records from Settings.

---

## Running Tests

```powershell
# Backend test suite (27 tests covering parsing, ML, SHAP, SSRF, DB, reports, awareness)
backend\.venv\Scripts\python.exe -m pytest backend\tests -v

# Frontend TypeScript check & production build
npm --prefix frontend run build
```

---

## Screenshots

Run the application locally and capture UI screenshots into `docs/screenshots/` if showcasing in a portfolio:
- Intelligence Command Center (`/`)
- Email Forensics (`/email`)
- URL Investigation (`/url`)
- Explainable AI Investigation (`/explain`)
- Research & Model Evaluation (`/research`)

---

## Known Limitations & Future Improvements

See [research_notes/limitations.md](research_notes/limitations.md) for a detailed analysis of email corpus/temporal shift (`easy_ham` 2003 vs. Nazario 2023), URL hosting-platform n-gram bias, and static analysis boundaries.

Planned future work:
- Incorporate a contemporary, consented/licensed benign email corpus to reduce temporal shift against 2003 `easy_ham`.
- Add PostgreSQL Alembic migrations for multi-analyst deployment.
- Add calibrated probability reliability curves (Platt scaling / isotonic calibration) in the Research & Evaluation view.

## Research & Evaluation

VEILTRACE is designed to support experimentation with phishing detection models, feature engineering, explainability methods, and performance evaluation.

Evaluation includes precision, recall, F1-score, accuracy, confusion matrices, false-positive analysis, and other suitable metrics.

## Project Vision

VEILTRACE aims to bridge the gap between automated phishing detection and understandable cybersecurity intelligence by making threat analysis more transparent, interpretable, and accessible.

**Project Category:** Artificial Intelligence | Cybersecurity | Phishing Detection | Explainable AI | Threat Intelligence
