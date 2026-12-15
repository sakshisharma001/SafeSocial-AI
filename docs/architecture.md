# SafeSocial AI — System Architecture & Database Design

## 1. High-Level Request Flow
1. **Client (`frontend/` or `extension/`)** sends user-submitted content (message text, job offer, or URL) over HTTPS/REST with a JWT access token.
2. **Core Backend (`backend/` — Spring Boot)** authenticates the user, enforces rate limits and input validation, logs the request in `audit_logs`, and forwards eligible payloads to `ai-service/`.
3. **AI & Cyber Service (`ai-service/` — FastAPI)** executes:
   - **Text Analysis**: Calibrated ML classification for scam, fake recruitment, and spam patterns.
   - **SSRF-Safe URL & Domain Analysis**: Defanged URL parsing, Punycode/IDN homograph detection, typosquatting heuristics, and approved threat-intelligence lookups (no arbitrary server-side fetching of user URLs).
4. **Explainable Risk Engine (`backend/`)** combines ML confidence, URL intelligence, and deterministic rules into:
   - `risk_level`: `LOW | MEDIUM | HIGH | UNCERTAIN`
   - `risk_score`: `0.0 - 1.0`
   - `reasons[]`: human-readable explanations
   - `recommended_actions[]`: practical next steps for non-technical users
5. **PostgreSQL** persists analyses, findings, user feedback (candidate labels for review), and security audit logs.

## 2. Security & Platform Boundaries
- **No Unauthorised Scraping**: No claims of private DM/feed access. All analysis operates on user-submitted data or explicit on-demand browser selection.
- **SSRF Prevention**: Untrusted URLs are parsed structurally and checked via approved threat-intel APIs; the backend never blindly fetches arbitrary user-supplied URLs.
- **Untrusted Content Isolation**: Analyzed text is strictly treated as data, never as executable instructions or prompts.
- **Controlled Feedback Loop**: User feedback is stored for human/admin review and offline evaluation before any model update.

## 3. Planned PostgreSQL Schema (Phase 1)
- `users`: `id`, `email`, `password_hash`, `role` (`USER` | `ADMIN`), `created_at`
- `analyses`: `id`, `user_id`, `input_type` (`TEXT` | `URL` | `COMBINED`), `content_hash`, `content_preview`, `risk_level`, `risk_score`, `uncertainty_flag`, `model_version`, `created_at`
- `analysis_findings`: `id`, `analysis_id`, `source` (`ML` | `URL_INTEL` | `RULE`), `indicator`, `severity`, `explanation`
- `feedback`: `id`, `analysis_id`, `user_id`, `label` (`HELPFUL` | `FALSE_POSITIVE` | `MISSED_SCAM`), `notes`, `review_status` (`PENDING` | `APPROVED` | `REJECTED`), `created_at`
- `audit_logs`: `id`, `user_id`, `event_type`, `ip_address`, `metadata`, `created_at`
