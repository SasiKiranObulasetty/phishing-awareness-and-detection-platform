# Phishing Awareness & Detection Platform

An interactive AppSec & SOC triage platform that detects spoofed RFC email headers, lookalike/typosquatted URLs, and social-engineering lures—paired with a persistent SQLite audit log and an interactive phishing awareness training quiz.

---

## Overview & Problem

Staff, students, and enterprise teams frequently fall victim to phishing campaigns built on subtle deception: mismatched `From` vs. `Reply-To`/`Return-Path` headers, failed `SPF`/`DKIM`/`DMARC` checks, Punycode (`xn--`) IDN homograph domains, raw IP literal login pages, and brand typosquatting.

This platform addresses both **technical detection** and **human-layer defense**:
- **Analysts & Helpdesk Staff** can paste raw RFC 5322 email headers or suspicious URLs to receive an immediate `0–100` threat score, `Safe` / `Suspicious` / `Phishing` verdict, itemized indicator weights, and SOC remediation steps.
- **Learners & Employees** can complete scenario-based phishing awareness quizzes with immediate explanations and score tracking.

---

## Motivation & Objectives

1. **Transparent Risk Scoring**: Replace opaque "black-box" verdicts with itemized, point-weighted indicators (`critical`, `high`, `medium`, `low`, `info`) that explain *why* an email or URL was flagged.
2. **RFC-Compliant Email Forensics**: Inspect multi-header alignment (`From`, `Reply-To`, `Return-Path`), display-name impersonation, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), and embedded URLs in one pass.
3. **Lexical & Brand-Impersonation URL Analysis**: Catch Punycode homographs, raw IPv4/IPv6 literals, `@` userinfo masking, excessive subdomains, suspicious TLDs, URL shorteners, and Damerau-Levenshtein / homoglyph brand typosquatting without false-flagging official HTTPS domains.
4. **Measurable Awareness Training**: Serve curated real-world phishing scenarios without exposing answer keys until server-side grading, persisting learner scores and badges in SQLite.

---

## Key Features

- **RFC Email Header & Lure Analyzer (`POST /analyze-email`, `/api/analyze-email`)**:
  - Parses raw RFC 5322 headers (`email.parser`) or structured override fields.
  - Flags `From` vs. `Reply-To` and `From` vs. `Return-Path` domain mismatches, multiple `From` headers, and display-name brand/email spoofing.
  - Parses `Authentication-Results` and `Received-SPF` for `spf`, `dkim`, and `dmarc` status.
  - Detects urgency / Business Email Compromise (BEC) language and automatically extracts & scores embedded URLs.
- **URL Lexical & Lookalike Risk Scanner (`POST /analyze-url`, `/api/analyze-url`)**:
  - Detects Punycode (`xn--`), raw IPv4/IPv6/decimal IP literals, `@` userinfo host masking, excessive subdomain nesting, high-risk TLDs, URL shorteners, non-standard ports, and plaintext HTTP.
  - Compares non-official domains against protected brands using homoglyph normalization (`0->o`, `1->l`, `rn->m`, etc.), combo-squatting checks, subdomain brand checks, and Damerau-Levenshtein edit distance.
- **Interactive SOC Web Dashboard (`/`)**:
  - Animated SVG semicircle **Risk Meter** (`0–100`), color-coded verdict badge, structured metadata cards, itemized **Indicator Breakdown**, one-click non-PII sample presets, filterable **Inspection History**, and the **Phishing Awareness Quiz** module.
- **Persistent Audit History (`GET /history`, `GET /history/{id}`, `DELETE /history/{id}`)**:
  - Stores every email and URL scan in SQLite with filtering by `analysis_type` and `verdict`.
- **Phishing Awareness Quiz (`GET /quiz/questions`, `POST /quiz/submit`, `GET /quiz/attempts`)**:
  - 10 curated scenarios across Email Headers, URL Analysis, Email Authentication, Social Engineering, and Threat Triage.
  - Grades submissions server-side, awards badges (`Phishing Defender`, `SOC Vigilant`, `Awareness Apprentice`, `Needs Refresher Training`), and persists attempt history.

---

## Tech Stack

- **Backend**: Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2.x, Uvicorn
- **Database**: SQLite (`phishing_platform.db`, configurable via `DATABASE_URL`)
- **Frontend**: Vanilla HTML5, CSS3, ES6+ JavaScript (XSS-safe DOM construction via `textContent`)
- **Testing**: `pytest` + FastAPI `TestClient` (`httpx`) with isolated temporary SQLite databases

---

## Architecture

```mermaid
flowchart LR
    UI["Frontend Dashboard (HTML / CSS / JS)"] -->|POST /api/analyze-email| API["FastAPI App (backend/app.py)"]
    UI -->|POST /api/analyze-url| API
    UI -->|GET & DELETE /api/history| API
    UI -->|GET /api/quiz/questions & POST /api/quiz/submit| API

    API --> EmailSvc["Email Analyzer (email_analyzer.py)"]
    API --> UrlSvc["URL Analyzer (url_analyzer.py)"]
    API --> QuizSvc["Quiz Service (quiz_service.py)"]
    API --> HistSvc["History Service (history_service.py)"]

    EmailSvc -->|Scans Embedded URLs| UrlSvc
    HistSvc --> DB[("SQLite (SQLAlchemy ORM)")]
    QuizSvc --> DB
    QuizSvc -->|Seeds on Startup| Seeds["data/quiz_questions.json"]
```

For detailed scoring weights, threat thresholds, and security controls, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/PRD.md](docs/PRD.md).

---

## Directory Structure

```text
Phishing_Awareness_and_Detection_Platform/
├── backend/
│   ├── __init__.py
│   ├── app.py                  # FastAPI app, lifespan bootstrap, static mount, API routes
│   ├── config.py               # Environment configuration & DB path resolution
│   ├── db.py                   # SQLAlchemy engine, sessionmaker, init_db()
│   ├── models.py               # ORM tables: AnalysisRecord, QuizQuestion, QuizSubmission
│   ├── schemas.py              # Pydantic v2 validation models
│   └── services/
│       ├── __init__.py
│       ├── email_analyzer.py   # RFC header, auth, lure, and embedded URL engine
│       ├── url_analyzer.py     # Lexical, Punycode, IP, and brand-typosquat scorer
│       ├── history_service.py  # SQLite analysis history CRUD
│       └── quiz_service.py     # Quiz seeding, retrieval, grading, and attempt logging
├── frontend/
│   ├── index.html              # Responsive SOC analyzer & quiz UI
│   ├── styles.css              # Dark-slate cybersecurity dashboard styling
│   └── app.js                  # API integration, SVG Risk Meter, safe DOM rendering
├── data/
│   ├── quiz_questions.json     # 10 curated awareness quiz scenarios (zero PII)
│   └── sample_cases.json       # One-click sample phishing & benign emails/URLs
├── docs/
│   ├── ARCHITECTURE.md         # System design, scoring rules, security controls
│   └── PRD.md                  # Product requirements & acceptance criteria
├── deploy/
│   ├── .env.example            # Sample environment configuration
│   ├── Dockerfile              # Production container image definition
│   ├── docker-compose.yml      # Local multi-restart compose stack with persistent volume
│   └── render.yaml             # Render Web Service deployment blueprint
├── tests/
│   ├── conftest.py             # Isolated tmp_path SQLite fixture & sys.path setup
│   ├── test_api_and_history.py # FastAPI endpoints, history CRUD, negative validation
│   ├── test_email_analyzer.py  # Spoofing, auth failure, and safe email unit tests
│   ├── test_quiz.py            # Answer secrecy, grading, persistence, error handling
│   └── test_url_analyzer.py    # Punycode, IP literal, typosquatting, safe HTTPS tests
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Prerequisites & Setup

- Python 3.11+ (verified on Python 3.14)
- `pip` or virtual environment

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

---

## Environment Variables

Copy `deploy/.env.example` to `.env` if you want to customize runtime settings:

| Variable | Default | Description |
| --- | --- | --- |
| `APP_NAME` | `Phishing Awareness & Detection Platform` | Display title in API metadata and health responses |
| `APP_VERSION` | `1.0.0` | Application version reported by `/health` |
| `LOG_LEVEL` | `INFO` | Python logging verbosity |
| `DATABASE_URL` | `sqlite:///./phishing_platform.db` | SQLAlchemy database connection URI |

---

## Verified Run & Test Commands

### Run the Application Locally

```bash
uvicorn backend.app:app --host 0.0.0.0 --port 8000 --reload
```

Then open:
- Web Dashboard: `http://localhost:8000/`
- Interactive OpenAPI Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`

### Run the Automated Test Suite

Verified test execution in this workspace:

```bash
python -m pytest tests -v
```

Observed result: **23 passed, 0 failed** (`tests/test_api_and_history.py`, `tests/test_email_analyzer.py`, `tests/test_quiz.py`, `tests/test_url_analyzer.py`), covering Reply-To/Return-Path spoofing, SPF/DKIM/DMARC failures, Punycode (`xn--`), IPv4/IPv6 literals, `@` userinfo masking, brand typosquatting, benign HTTPS scoring, SQLite history CRUD, quiz grading/persistence, and negative validation cases (`400`/`404`/`422`).

---

## Deployment (`deploy/`)

- **Render**: Use `deploy/render.yaml` (`uvicorn backend.app:app --host 0.0.0.0 --port $PORT`, health check at `/health`).
- **Docker / Compose**: `deploy/Dockerfile` and `deploy/docker-compose.yml` are prepared for container environments with persistent SQLite volume mounting:
  ```bash
  docker compose -f deploy/docker-compose.yml up --build
  ```
  *(Note: Container builds were not executed locally because a Docker daemon is not installed on the local Windows host.)*

---

## Limitations

- **Static / Heuristic Analysis Only**: Email and URL verdicts rely on deterministic RFC header parsing, lexical features, and curated brand/TLD rules rather than live DNS/WHOIS/MX lookups, TLS certificate inspection, or external threat-intelligence feeds.
- **No Active Sandboxing**: Embedded URLs are scored lexically without fetching remote HTML or executing JavaScript payloads.
- **Local Quiz Auth Model**: Quiz submissions track participant names/handles for awareness training rather than enforcing enterprise SSO authentication.
