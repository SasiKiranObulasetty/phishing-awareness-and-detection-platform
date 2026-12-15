# Product Requirements Document (PRD) — Phishing Awareness & Detection Platform

## 1. Problem Statement
University staff, students, and enterprise employees routinely encounter phishing emails disguised with spoofed display names, mismatched `Reply-To` / `Return-Path` headers, failed `SPF`/`DKIM`/`DMARC` checks, and lookalike URLs (Punycode `xn--` homographs, raw IP literals, and brand typosquatting). Organizations need a lightweight triage tool that both explains *why* an artifact is risky and trains users to spot attacks before clicking.

## 2. Target Users & Personas
- **SOC / AppSec Analyst**: Needs rapid header and URL triage with itemized risk weights and remediation guidance.
- **IT Helpdesk / Security Trainer**: Needs repeatable real-world scenarios and a self-paced quiz that tracks staff training scores.
- **Staff / Students**: Needs an accessible Risk Meter to verify suspicious messages before interacting with links.

## 3. Functional Requirements
1. **Email Header & Content Analyzer (`/analyze-email`)**:
   - Parse raw RFC 5322 headers or structured header fields.
   - Detect `From` vs `Reply-To` / `Return-Path` domain mismatches and display-name brand impersonation.
   - Parse `Authentication-Results` (`spf`, `dkim`, `dmarc`) and `Received-SPF`.
   - Extract and score embedded URLs from email body text.
   - Return `0–100` `threat_score`, `Safe`/`Suspicious`/`Phishing` verdict, itemized indicators, and remediation steps.
2. **URL Risk Scanner (`/analyze-url`)**:
   - Detect Punycode (`xn--`), raw IP literals, `@` userinfo masking, excessive subdomains, suspicious TLDs, URL shorteners, unencrypted HTTP, and brand typosquatting/combo-squatting.
   - Score legitimate official HTTPS domains (e.g., `docs.python.org`, `github.com`, `accounts.google.com`) safely (`< 30`).
3. **Inspection History (`/history`)**:
   - Persist all email and URL scans in SQLite with type/verdict filtering, inspection, and deletion.
4. **Phishing Awareness Quiz (`/quiz/questions`, `/quiz/submit`, `/quiz/attempts`)**:
   - Serve 10 curated scenarios without leaking answers.
   - Grade answers server-side, assign mastery badges, return per-question explanations, and persist attempt scores.

## 4. Non-Functional Requirements
- Deterministic local execution with zero external API keys required.
- Clean HTTP error codes (`400`, `404`, `422`) for invalid inputs or missing records.
- Responsive web dashboard served directly from FastAPI at `/`.
