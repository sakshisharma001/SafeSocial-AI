# SafeSocial AI

An explainable, security-first personal digital safety platform that helps everyday users evaluate suspicious messages, recruitment offers, and URLs without relying on invasive scraping or opaque "black-box" labels.

## Architecture Overview
- **Frontend (`frontend/`)**: React + TypeScript + Vite + Tailwind CSS
- **Core Backend (`backend/`)**: Java + Spring Boot + Spring Security (JWT/RBAC, validation, rate limiting, audit logging, Explainable Risk Engine)
- **AI & Cyber Service (`ai-service/`)**: Python + FastAPI (Scam/Spam NLP classification, SSRF-safe URL & domain intelligence, Threat Intel lookups)
- **Database**: PostgreSQL
- **Browser Extension (`extension/`)**: Chrome Manifest V3 (on-demand analysis of user-selected text/URLs)

## Documentation
- [System Architecture & DB Schema](docs/architecture.md)

## Status
- **Day 1**: Monorepo skeleton, environment template, PostgreSQL Compose config, and architecture docs initialized.
