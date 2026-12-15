"""FastAPI entrypoint for Phishing Awareness & Detection Platform."""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from backend.config import APP_NAME, APP_VERSION, DATA_DIR, FRONTEND_DIR, LOG_LEVEL
from backend.db import get_db, get_session_factory, init_db
from backend.schemas import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    HistoryItemResponse,
    QuizAttemptSummary,
    QuizQuestionPublic,
    QuizSubmitRequest,
    QuizSubmitResponse,
    UrlAnalysisRequest,
    UrlAnalysisResponse,
    VerdictType,
)
from backend.services.email_analyzer import analyze_email
from backend.services.history_service import (
    delete_history_item,
    get_history_item,
    list_history,
    save_email_analysis,
    save_url_analysis,
)
from backend.services.quiz_service import (
    grade_and_save_submission,
    list_public_questions,
    list_quiz_attempts,
    seed_quiz_questions,
)
from backend.services.url_analyzer import analyze_url

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("phishing_platform")


def bootstrap_app() -> None:
    """Idempotent startup helper to initialize SQLite schema and seed quiz scenarios."""
    init_db()
    session_factory = get_session_factory()
    with session_factory() as db:
        inserted = seed_quiz_questions(db)
        if inserted:
            logger.info("Seeded %d phishing awareness quiz questions.", inserted)


@asynccontextmanager
async def lifespan(_: FastAPI):
    bootstrap_app()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "Interactive Phishing Awareness & Detection Platform featuring RFC email header "
        "inspection, URL lexical/typosquatting scoring, persistent history, and awareness quizzes."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

router = APIRouter()


@router.get("/health")
def health_check() -> dict[str, str]:
    """Liveness and readiness check."""
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@router.get("/samples")
def get_sample_cases() -> dict[str, list[dict[str, str]]]:
    """Return non-PII sample phishing and benign emails/URLs for interactive testing."""
    samples_path = DATA_DIR / "sample_cases.json"
    if not samples_path.exists():
        return {"emails": [], "urls": []}
    return json.loads(samples_path.read_text(encoding="utf-8"))


@router.post("/analyze-url", response_model=UrlAnalysisResponse, status_code=status.HTTP_200_OK)
def analyze_url_endpoint(
    payload: UrlAnalysisRequest,
    db: Session = Depends(get_db),
) -> UrlAnalysisResponse:
    """Inspect a URL for punycode, IP literals, typosquatting, suspicious TLDs, and credential lures."""
    try:
        result = analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record = save_url_analysis(db, result)
    result.id = record.id
    result.created_at = record.created_at
    return result


@router.post("/analyze-email", response_model=EmailAnalysisResponse, status_code=status.HTTP_200_OK)
def analyze_email_endpoint(
    payload: EmailAnalysisRequest,
    db: Session = Depends(get_db),
) -> EmailAnalysisResponse:
    """Inspect RFC email headers, SPF/DKIM/DMARC auth results, lure content, and embedded URLs."""
    result = analyze_email(payload)
    record = save_email_analysis(db, result)
    result.id = record.id
    result.created_at = record.created_at
    return result


@router.get("/history", response_model=list[HistoryItemResponse])
def get_history_endpoint(
    analysis_type: Literal["email", "url"] | None = Query(default=None),
    verdict: VerdictType | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[HistoryItemResponse]:
    """Retrieve persisted email and URL analysis history."""
    return list_history(db, analysis_type=analysis_type, verdict=verdict, limit=limit)


@router.get("/history/{record_id}", response_model=HistoryItemResponse)
def get_history_detail_endpoint(
    record_id: int,
    db: Session = Depends(get_db),
) -> HistoryItemResponse:
    """Retrieve a single analysis history record by ID."""
    item = get_history_item(db, record_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis record {record_id} not found.",
        )
    return item


@router.delete("/history/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_history_endpoint(
    record_id: int,
    db: Session = Depends(get_db),
) -> None:
    """Delete an analysis history record by ID."""
    deleted = delete_history_item(db, record_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis record {record_id} not found.",
        )


@router.get("/quiz/questions", response_model=list[QuizQuestionPublic])
def get_quiz_questions_endpoint(
    category: str | None = Query(default=None),
    difficulty: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
) -> list[QuizQuestionPublic]:
    """List phishing awareness quiz questions without answer keys."""
    return list_public_questions(db, category=category, difficulty=difficulty, limit=limit)


@router.post("/quiz/submit", response_model=QuizSubmitResponse, status_code=status.HTTP_201_CREATED)
def submit_quiz_endpoint(
    payload: QuizSubmitRequest,
    db: Session = Depends(get_db),
) -> QuizSubmitResponse:
    """Grade a quiz submission, persist the score, and return detailed explanations."""
    try:
        return grade_and_save_submission(db, payload)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/quiz/attempts", response_model=list[QuizAttemptSummary])
def get_quiz_attempts_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> list[QuizAttemptSummary]:
    """List recent phishing awareness quiz attempts."""
    return list_quiz_attempts(db, limit=limit)


# Mount canonical /api routes and direct root aliases (/analyze-email, /analyze-url, /history, /quiz/*)
app.include_router(router, prefix="/api")
app.include_router(router, include_in_schema=False)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_frontend():
    """Serve the interactive web dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Frontend bundle not found.")
    return FileResponse(index_path)
