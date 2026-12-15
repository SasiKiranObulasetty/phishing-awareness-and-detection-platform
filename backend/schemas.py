"""Pydantic request and response schemas for API validation."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


VerdictType = Literal["Safe", "Suspicious", "Phishing"]
SeverityType = Literal["critical", "high", "medium", "low", "info"]


class IndicatorItem(BaseModel):
    """Single risk indicator contributing to the overall threat score."""

    category: str
    severity: SeverityType
    points: int = Field(ge=0, le=100)
    title: str
    detail: str


class UrlAnalysisRequest(BaseModel):
    """Input payload for URL lexical & heuristic analysis."""

    url: str = Field(..., min_length=1, max_length=2048, description="URL or domain to inspect.")

    @field_validator("url")
    @classmethod
    def strip_and_validate(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL must not be empty or whitespace.")
        return cleaned


class UrlAnalysisResponse(BaseModel):
    """Detailed risk assessment for a single URL."""

    id: int | None = None
    normalized_url: str
    domain: str
    threat_score: int = Field(ge=0, le=100)
    verdict: VerdictType
    indicators: list[IndicatorItem]
    reasons: list[str]
    features: dict[str, Any]
    recommendations: list[str]
    created_at: datetime | None = None


class EmailAnalysisRequest(BaseModel):
    """Input payload for RFC email header and content analysis."""

    raw_headers: str | None = Field(
        default=None,
        max_length=32768,
        description="Raw RFC 5322 email headers block.",
    )
    from_header: str | None = Field(default=None, max_length=512)
    reply_to: str | None = Field(default=None, max_length=512)
    return_path: str | None = Field(default=None, max_length=512)
    authentication_results: str | None = Field(default=None, max_length=4096)
    subject: str | None = Field(default=None, max_length=1000)
    body: str | None = Field(default=None, max_length=65536)

    @model_validator(mode="after")
    def require_email_content(self) -> EmailAnalysisRequest:
        has_content = any(
            bool(val and val.strip())
            for val in (
                self.raw_headers,
                self.from_header,
                self.reply_to,
                self.return_path,
                self.authentication_results,
                self.subject,
                self.body,
            )
        )
        if not has_content:
            raise ValueError(
                "Provide raw_headers or at least one structured header/subject/body field."
            )
        return self


class EmailAnalysisResponse(BaseModel):
    """Detailed risk assessment for an email message."""

    id: int | None = None
    threat_score: int = Field(ge=0, le=100)
    verdict: VerdictType
    extracted_headers: dict[str, Any]
    indicators: list[IndicatorItem]
    reasons: list[str]
    embedded_urls: list[UrlAnalysisResponse]
    recommendations: list[str]
    created_at: datetime | None = None


class HistoryItemResponse(BaseModel):
    """Stored analysis record summary and details."""

    id: int
    analysis_type: Literal["email", "url"]
    target_summary: str
    threat_score: int = Field(ge=0, le=100)
    verdict: VerdictType
    reasons: list[str]
    details: dict[str, Any]
    created_at: datetime


class QuizQuestionPublic(BaseModel):
    """Public quiz question payload without answer key leakage."""

    id: str
    category: str
    difficulty: str
    prompt: str
    artifact: str
    options: list[str]


class QuizAnswerInput(BaseModel):
    """Single answered quiz question."""

    question_id: str = Field(..., min_length=1, max_length=64)
    selected_option_index: int = Field(..., ge=0, le=10)


class QuizSubmitRequest(BaseModel):
    """Payload to grade and persist a phishing awareness quiz attempt."""

    participant_name: str = Field(
        default="Anonymous Analyst",
        min_length=1,
        max_length=80,
    )
    answers: list[QuizAnswerInput] = Field(..., min_length=1, max_length=50)

    @field_validator("participant_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if not cleaned:
            return "Anonymous Analyst"
        return cleaned


class QuizQuestionFeedback(BaseModel):
    """Per-question grading feedback."""

    question_id: str
    category: str
    selected_option_index: int
    correct_option_index: int
    is_correct: bool
    explanation: str


class QuizSubmitResponse(BaseModel):
    """Graded quiz summary persisted in SQLite."""

    submission_id: int
    participant_name: str
    total_questions: int
    correct_count: int
    score_percent: int = Field(ge=0, le=100)
    badge: str
    results: list[QuizQuestionFeedback]
    submitted_at: datetime


class QuizAttemptSummary(BaseModel):
    """Historical quiz submission summary."""

    submission_id: int
    participant_name: str
    total_questions: int
    correct_count: int
    score_percent: int
    badge: str
    submitted_at: datetime
