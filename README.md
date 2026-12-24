<div align="center">

# 🛡️ SafeSocial AI

**Explainable, security-first digital safety platform for detecting scams, fake recruitment offers, spam, abusive messages, and suspicious URLs.**

![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-3.4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)
![Java](https://img.shields.io/badge/Java-21-007396?style=for-the-badge&logo=openjdk&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring_Boot-4.2-6DB33F?style=for-the-badge&logo=springboot&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Database-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-30%2F30_Passing-22c55e?style=for-the-badge)

[Overview](#-overview) · [Status](#-project-status) · [Architecture](#-architecture) · [API](#-api-endpoints) · [ML Evaluation](#-ml-evaluation-baseline-v1) · [Setup](#-local-setup)

</div>

---

## 📌 Overview

Everyday internet users regularly encounter fake job/internship offers, phishing links, UPI/OTP lures, spam, and abusive messages. Existing security tools are often fragmented or give opaque labels without explaining *why* something is risky.

**SafeSocial AI** bridges that gap by combining:
- **Trained ML classification** (scam vs safe probability with token-level signals)
- **Transparent heuristic rules** (upfront fees, OTP lures, fake jobs, off-platform Telegram/WhatsApp lures, spam, abusive threats)
- **SSRF-safe URL intelligence** (static parsing, defanging, Punycode/IDN homographs, lookalike domains — never blindly fetching untrusted links)
- **Explainable risk scoring** (`LOW`, `MEDIUM`, `HIGH`, or `UNCERTAIN` with `0.00–1.00` score and concrete recommended actions)

> 🔒 **Privacy-first:** No invasive social-media scraping or private message access. Users submit only the text or URL they want evaluated.

---

## 📊 Project Status

| Module | Stack | Status | Verification |
| :--- | :--- | :---: | :--- |
| **Core Backend** (`backend/`) | Java 21 · Spring Boot · Spring Security · Flyway | ✅ Pushed | `11/11` tests passing (`./mvnw test`) |
| **AI & Cyber Service** (`ai-service/`) | Python 3.12 · FastAPI · scikit-learn | ✅ Pushed | `19/19` tests passing (`python -m pytest`) |
| **Frontend Dashboard** (`frontend/`) | React · TypeScript · Vite · Tailwind CSS | ✅ Pushed | Production build passing (`npm run build`) |
| **Browser Extension** (`extension/`) | Chrome Manifest V3 | 🗺️ Planned | Future phase (outside MVP) |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    U["React + TS Frontend\n(Vite · Tailwind)"] -->|"REST + JWT"| B["Spring Boot API\nAuth · RBAC · Rate Limit · Audit"]
    B -->|"Persist"| DB[("PostgreSQL\nFlyway Schema")]
    B -->|"Internal HTTP"| AI["FastAPI AI Service\nML + Rules + URL Intel"]
    AI -->|"Structured Findings"| B
    B -->|"Explainable Risk Score\n& Actions"| U
```

**Strict Service Boundaries**
- **Spring Boot** owns authentication, authorization (`USER`/`ADMIN`), validation, rate limiting, audit logging, persistence, and the `ExplainableRiskEngine`.
- **FastAPI** owns ML inference, deterministic text rules, SSRF-safe static URL analysis, and optional threat-intel lookups.
- **ML predictions and rule-based heuristics are always labeled separately** so users know what came from a trained model vs. a deterministic pattern.

---

## ✨ Key Features Implemented

### Core Backend (`backend/`)
- 🔐 **Auth & Security:** Registration, login, BCrypt password hashing, JWT Bearer auth, role-based access control (`USER` / `ADMIN`), rate limiting, and audit logs.
- 🛡️ **IDOR Protection:** Strict ownership checks on every analysis detail and feedback endpoint (OWASP API1).
- 🧠 **Explainable Risk Engine:** Fuses ML probability, rule signals, and URL findings into `LOW` / `MEDIUM` / `HIGH` / `UNCERTAIN` with tailored safety actions.
- 📝 **User Feedback Loop:** Users can label analyses as `HELPFUL`, `FALSE_POSITIVE`, or `MISSED_SCAM` with optional notes.
- 🛟 **Graceful Degradation:** If the AI service is unreachable, requests fall back cleanly to `UNCERTAIN` instead of failing silently.

### AI & Cyber Service (`ai-service/`)
- 🤖 **Scam Classifier (`baseline-v1`):** `TfidfVectorizer(1,2) + LogisticRegression(balanced)` returning probability, confidence, uncertainty flag, and top contributing tokens.
- 📏 **Rule-Based Indicators (9 patterns):**
  - `UPFRONT_PAYMENT_REQUEST` · `CREDENTIAL_OR_OTP_LURE` · `REMOTE_ACCESS_APP_LURE`
  - `CRYPTO_GUARANTEED_RETURN` · `URGENCY_PRESSURE`
  - `FAKE_JOB_OFFER_NO_INTERVIEW` · `OFF_PLATFORM_RECRUITER_LURE`
  - `SPAM_PROMO_PATTERN` · `ABUSIVE_OR_THREAT_LANGUAGE`
- 🔗 **SSRF-Safe URL Analyzer:** Defangs URLs, inspects scheme/hostname/domain structure, detects Punycode/IDN homographs and lookalike typosquatting, and skips external lookups for private/metadata IPs.

---

## 🔌 API Endpoints

### Spring Boot Backend (`:8080`)
| Method | Endpoint | Auth | Description |
| :--- | :--- | :---: | :--- |
| `POST` | `/api/auth/register` | Public | Register a new user account |
| `POST` | `/api/auth/login` | Public | Authenticate and receive JWT token |
| `GET` | `/api/auth/me` | JWT | Fetch authenticated user profile |
| `POST` | `/api/analyses` | JWT | Analyze `text`, `url`, or both |
| `GET` | `/api/analyses` | JWT | List current user's analysis history |
| `GET` | `/api/analyses/{id}` | JWT | Get detailed findings & recommendations |
| `POST` | `/api/analyses/{id}/feedback` | JWT | Submit feedback (`HELPFUL`, `FALSE_POSITIVE`, `MISSED_SCAM`) |
| `GET` | `/api/analyses/{id}/feedback` | JWT | List feedback submitted for an analysis |
| `GET` | `/api/admin/audit-logs/recent` | Admin | View recent security audit logs |

### FastAPI AI Service (`:8000`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check |
| `POST` | `/analyze/text` | ML classification + rule signals + extracted URLs |
| `POST` | `/analyze/url` | SSRF-safe static URL risk analysis |

---

## 📈 ML Evaluation (`baseline-v1`)

Source: [`ai-service/models/baseline_metrics.json`](ai-service/models/baseline_metrics.json) · Dataset Card: [`docs/ml-dataset-card.md`](docs/ml-dataset-card.md)

- **Algorithm:** `TfidfVectorizer(1,2) + LogisticRegression(balanced)`
- **Dataset Split:** `scam_samples.csv` — **84** train / **18** validation / **18** test (120 samples total, zero data leakage)

| Split | Samples | Precision | Recall | F1-Score | ROC-AUC | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Validation** | 18 | `1.0000` | `0.7778` | `0.8750` | `0.9877` | `0.8889` |
| **Test** | 18 | `0.8182` | `1.0000` | `0.9000` | `0.9753` | `0.8889` |

> **Honesty note:** Because the baseline dataset is small (120 samples), these metrics are reported strictly as a baseline benchmark. Recruitment fraud, spam, and abusive language indicators are currently deterministic rules—not separate trained multi-class ML models.

---

## 🚀 Local Setup

### Prerequisites
- **Docker** (for PostgreSQL)
- **Python 3.12+**
- **Java 21 (JDK)**
- **Node.js 20+**

### 1. Start PostgreSQL
```bash
cp .env.example .env
docker compose up -d
```

### 2. Run AI Service (`:8000`)
```bash
cd ai-service
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
Run tests:
```bash
python -m pytest -v
```

### 3. Run Spring Boot Backend (`:8080`)
```bash
cd backend
./mvnw spring-boot:run         # Windows: .\mvnw.cmd spring-boot:run
```
Run tests:
```bash
./mvnw test                    # Windows: .\mvnw.cmd test
```

### 4. Run Frontend Dashboard (`:5173`)
```bash
cd frontend
cp .env.example .env           # Windows: copy .env.example .env
npm install
npm run dev
```
Build for production:
```bash
npm run build
```

---

## 📁 Project Structure

```text
SafeSocial-AI/
├── backend/              # Java 21 + Spring Boot API, security, Flyway, risk engine
├── ai-service/           # Python 3.12 + FastAPI, ML baseline, rules, URL analyzer
├── docs/                 # Architecture spec & ML dataset card
├── frontend/             # React + TypeScript + Vite + Tailwind CSS dashboard
├── extension/            # Chrome MV3 extension (future phase)
├── docker-compose.yml    # Local PostgreSQL configuration
└── .env.example          # Environment variable template
```

---

## ⚠️ Known Limitations & Roadmap

- [x] Secure Spring Boot backend with JWT, RBAC, rate limiting, audit logs, and Flyway migrations
- [x] FastAPI service with `baseline-v1` scam classifier, 9 heuristic rules, and SSRF-safe URL analysis
- [x] User feedback API with strict IDOR ownership checks
- [x] React + TypeScript + Tailwind frontend dashboard, analysis UI, history, and feedback views
- [ ] **Future:** Larger licensed multi-class ML dataset & Chrome Manifest V3 extension
- [ ] Live social platform integrations (Instagram/LinkedIn DMs, auto-blocking) are intentionally **out of scope**

---

## 📚 Documentation

- [System Architecture & DB Schema](docs/architecture.md)
- [ML Dataset Card](docs/ml-dataset-card.md)
