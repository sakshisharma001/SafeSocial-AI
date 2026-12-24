# SafeSocial AI

An explainable, security-first personal digital safety platform that helps everyday users evaluate suspicious messages, fake recruitment offers, spam/abusive text, and URLs without relying on invasive scraping or opaque "black-box" labels.

## Current Status
- **Backend (`backend/`)**: Complete & tested (`11/11` tests passing via `./mvnw test`)
- **AI & Cyber Service (`ai-service/`)**: Complete & tested (`19/19` tests passing via `python -m pytest`)
- **Frontend (`frontend/`)**: In progress (planned next)
- **Browser Extension (`extension/`)**: Future phase placeholder (Chrome Manifest V3 — out of MVP scope)

## Architecture Overview
- **Core Backend (`backend/`)**: Java 21 + Spring Boot + Spring Security (JWT/RBAC, validation, rate limiting, audit logging, Flyway migrations, Explainable Risk Engine)
- **AI & Cyber Service (`ai-service/`)**: Python 3.12 + FastAPI (Scam NLP baseline classifier, transparent rule checks for recruitment fraud/spam/abuse, SSRF-safe URL & domain intelligence, optional threat intel lookups)
- **Database**: PostgreSQL (H2 in-memory for automated backend tests)
- **Frontend (`frontend/`)**: React + TypeScript + Vite + Tailwind CSS *(upcoming)*

```text
Client / Frontend (upcoming) ──► Spring Boot API (JWT, RBAC, Rate Limit, Audit Logs)
                                       ├──► PostgreSQL (Flyway schema)
                                       └──► FastAPI AI Service (ML + Rules + SSRF-safe URL Intel)
```

## Implemented Features (Pushed to `main`)
- **Authentication & Security (`backend/`)**: Registration, login, JWT Bearer authentication, `USER`/`ADMIN` RBAC, rate limiting, strict IDOR ownership checks, and audit logging.
- **Analysis & Feedback API (`backend/`)**:
  - `POST /api/analyses` — analyze text, URL, or combined payload
  - `GET /api/analyses` — user-scoped analysis history
  - `GET /api/analyses/{id}` — analysis details (strict ownership check)
  - `POST /api/analyses/{id}/feedback` & `GET /api/analyses/{id}/feedback` — submit & view feedback (`HELPFUL`, `FALSE_POSITIVE`, `MISSED_SCAM`) with audit logging
- **Explainable Risk Engine (`backend/`)**: Combines ML probabilities, deterministic rule signals, and URL intelligence into `LOW`, `MEDIUM`, `HIGH`, or `UNCERTAIN` with a `0.00–1.00` score, concrete findings, model version, and tailored recommended actions.
- **Text & URL Analysis (`ai-service/`)**:
  - `GET /health` — service health check
  - `POST /analyze/text` — `baseline-v1` binary ML classifier (`SAFE` / `SCAM` / `UNCERTAIN`) separated from rule signals (`UPFRONT_PAYMENT_REQUEST`, `CREDENTIAL_OR_OTP_LURE`, `REMOTE_ACCESS_APP_LURE`, `CRYPTO_GUARANTEED_RETURN`, `URGENCY_PRESSURE`, `FAKE_JOB_OFFER_NO_INTERVIEW`, `OFF_PLATFORM_RECRUITER_LURE`, `SPAM_PROMO_PATTERN`, `ABUSIVE_OR_THREAT_LANGUAGE`).
  - `POST /analyze/url` — static SSRF-safe URL parsing, defanging, Punycode/IDN homograph, and lookalike indicators.

## Baseline ML Evaluation (`ai-service/models/baseline_metrics.json`)
- **Model**: `TfidfVectorizer(1,2) + LogisticRegression(balanced)` (`baseline-v1`)
- **Dataset**: `ai-service/data/scam_samples.csv` (see [docs/ml-dataset-card.md](docs/ml-dataset-card.md)) — 84 train / 18 validation / 18 test samples
- **Validation (n=18)**: Precision `1.0000`, Recall `0.7778`, F1 `0.8750`, ROC-AUC `0.9877`, Accuracy `0.8889`
- **Test (n=18)**: Precision `0.8182`, Recall `1.0000`, F1 `0.9000`, ROC-AUC `0.9753`, Accuracy `0.8889`

> Rule-based signals (`FAKE_JOB_OFFER_NO_INTERVIEW`, `OFF_PLATFORM_RECRUITER_LURE`, `SPAM_PROMO_PATTERN`, `ABUSIVE_OR_THREAT_LANGUAGE`, etc.) are deterministic heuristics and are reported separately from trained ML predictions.

## Local Setup & Commands

### 1. Database (PostgreSQL)
```bash
cp .env.example .env
docker compose up -d
```

### 2. AI Service (`ai-service/`)
```bash
cd ai-service
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
python -m pytest -v
```

### 3. Backend (`backend/`)
```bash
cd backend
./mvnw spring-boot:run    # Windows: .\mvnw.cmd spring-boot:run
./mvnw test               # Windows: .\mvnw.cmd test
```

## Documentation
- [System Architecture & DB Schema](docs/architecture.md)
- [ML Dataset Card](docs/ml-dataset-card.md)

## Known Limitations & Next Steps
- `scam_samples.csv` is a small baseline dataset (120 samples total); larger, multi-class licensed datasets are needed before claiming multi-category ML accuracy.
- Frontend dashboard UI is currently in progress and will be pushed next.
- Browser extension (`extension/`) and any live social platform integrations are out of scope for this MVP.
