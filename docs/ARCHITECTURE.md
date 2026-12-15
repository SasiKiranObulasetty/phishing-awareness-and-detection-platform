# Architecture — Phishing Awareness & Detection Platform

## 1. System Overview

The platform combines deterministic security telemetry (RFC 5322 email header forensics + lexical/brand-typosquatting URL scoring) with an interactive phishing awareness training lab backed by SQLite persistence.

```mermaid
flowchart LR
    UI["Frontend Dashboard (HTML/CSS/JS)"] -->|POST /api/analyze-email| API["FastAPI App (backend/app.py)"]
    UI -->|POST /api/analyze-url| API
    UI -->|GET /api/history & DELETE| API
    UI -->|GET /api/quiz/questions & POST /api/quiz/submit| API

    API --> EmailSvc["Email Analyzer (email_analyzer.py)"]
    API --> UrlSvc["URL Analyzer (url_analyzer.py)"]
    API --> QuizSvc["Quiz Service (quiz_service.py)"]
    API --> HistSvc["History Service (history_service.py)"]

    EmailSvc -->|"Correlates Embedded URLs"| UrlSvc
    HistSvc --> DB[("SQLite via SQLAlchemy ORM")]
    QuizSvc --> DB
    QuizSvc -->|"Seeds on Startup"| Data["data/quiz_questions.json"]
```

## 2. Core Components

| Module | Responsibility |
| --- | --- |
| `backend/app.py` | FastAPI lifecycle (`bootstrap_app`), static SPA mount at `/`, canonical `/api/*` routes, root aliases (`/analyze-email`, `/analyze-url`, `/history`, `/quiz/*`), and `/health`. |
| `backend/config.py` | Environment-driven paths and SQLite connection URL resolution. |
| `backend/db.py` | SQLAlchemy 2.x engine lifecycle, session factory, `init_db()`, and `get_db()` dependency. |
| `backend/models.py` | ORM tables: `analysis_records`, `quiz_questions`, `quiz_submissions`. |
| `backend/schemas.py` | Strict Pydantic v2 request/response contracts and input validation. |
| `backend/services/url_analyzer.py` | Lexical, structural, Punycode (`xn--`), IP literal, `@` userinfo, and Damerau-Levenshtein/homoglyph brand-impersonation scorer. |
| `backend/services/email_analyzer.py` | RFC 5322 header parser (`email.parser`), `From` vs `Reply-To`/`Return-Path` alignment, display-name spoofing, `SPF`/`DKIM`/`DMARC` parsing, urgency detection, and embedded URL correlation. |
| `backend/services/history_service.py` | CRUD operations for persisted analysis records. |
| `backend/services/quiz_service.py` | Idempotent scenario seeding, answer-key-safe retrieval, grading engine, badge assignment, and attempt persistence. |

## 3. Threat Scoring Model

Both analyzers produce a clamped `threat_score` in `[0, 100]` and deterministic verdict thresholds:

- **0–29 (`Safe`)**: No significant spoofing or lexical anomalies detected.
- **30–64 (`Suspicious`)**: Partial deception signals (e.g., URL shortener, display-name mismatch, softfail auth, or single medium-risk heuristic).
- **65–100 (`Phishing`)**: High-confidence malicious indicator combination (e.g., `Reply-To` spoofing + `DMARC` fail, Punycode + credential lure, raw IP login page, or brand typosquatting).

### URL Scoring Signals
- Userinfo `@` host masking (`+36`)
- Raw IPv4/IPv6/integer IP literal (`+42`)
- Punycode `xn--` / non-ASCII IDN host (`+40`)
- Brand homoglyph/typosquatting (`+45`) or combo-squatting / subdomain brand spoofing (`+34`)
- URL shortener (`+24`), excessive subdomains (`+18`), high-risk TLD (`+18`), plaintext HTTP (`+15`), non-standard port (`+14`), multi-hyphenated domain (`+12`), credential/urgency keywords on non-official domain (`+12` to `+20`), long URL (`+10`).

### Email Scoring Signals
- Display-name embedded email mismatch (`+36`) or protected brand impersonation (`+28`)
- `From` vs `Reply-To` domain mismatch (`+32`)
- `From` vs `Return-Path` domain mismatch (`+24`, reduced to `+10` when SPF/DKIM/DMARC all pass)
- Multiple `From` headers (`+25`)
- `dmarc=fail` (`+26`), `spf=fail` (`+22`), `dkim=fail` (`+20`), `spf=softfail` (`+14`), weak/missing auth (`+10`)
- Urgency/BEC language (`+10` to `+18`)
- Embedded phishing URL (`+25`) or suspicious URL (`+14`).

## 4. Security Controls
- **No dynamic SQL**: All persistence uses SQLAlchemy ORM parameterized queries.
- **XSS-safe UI**: `frontend/app.js` constructs DOM nodes with `textContent` rather than injecting untrusted email/URL strings into `innerHTML`.
- **Quiz Answer Integrity**: `GET /api/quiz/questions` strips `correct_option_index` and `explanation` until graded by `POST /api/quiz/submit`.
- **Input Validation**: Pydantic enforces length bounds and non-empty payloads; executable schemes (`javascript:`, `data:`) and malformed URLs return HTTP 400/422.
