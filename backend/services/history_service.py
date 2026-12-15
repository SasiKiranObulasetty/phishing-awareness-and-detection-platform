"""Persistence and query helpers for analysis history."""

from __future__ import annotations

import json
from typing import Literal

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.models import AnalysisRecord
from backend.schemas import (
    EmailAnalysisResponse,
    HistoryItemResponse,
    UrlAnalysisResponse,
    VerdictType,
)


def save_url_analysis(db: Session, result: UrlAnalysisResponse) -> AnalysisRecord:
    """Persist a URL analysis result in SQLite."""
    record = AnalysisRecord(
        analysis_type="url",
        target_summary=result.normalized_url[:500],
        threat_score=result.threat_score,
        verdict=result.verdict,
        reasons_json=json.dumps(result.reasons),
        details_json=result.model_dump_json(exclude={"id", "created_at"}),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def save_email_analysis(db: Session, result: EmailAnalysisResponse) -> AnalysisRecord:
    """Persist an email analysis result in SQLite."""
    from_addr = result.extracted_headers.get("from", {}).get("address") or "Unknown Sender"
    subject = result.extracted_headers.get("subject") or "(No Subject)"
    summary = f"{from_addr} — {subject}"[:500]
    record = AnalysisRecord(
        analysis_type="email",
        target_summary=summary,
        threat_score=result.threat_score,
        verdict=result.verdict,
        reasons_json=json.dumps(result.reasons),
        details_json=result.model_dump_json(exclude={"id", "created_at"}),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def record_to_schema(record: AnalysisRecord) -> HistoryItemResponse:
    """Convert an ORM AnalysisRecord to a Pydantic HistoryItemResponse."""
    return HistoryItemResponse(
        id=record.id,
        analysis_type=record.analysis_type,  # type: ignore[arg-type]
        target_summary=record.target_summary,
        threat_score=record.threat_score,
        verdict=record.verdict,  # type: ignore[arg-type]
        reasons=json.loads(record.reasons_json),
        details=json.loads(record.details_json),
        created_at=record.created_at,
    )


def list_history(
    db: Session,
    analysis_type: Literal["email", "url"] | None = None,
    verdict: VerdictType | None = None,
    limit: int = 50,
) -> list[HistoryItemResponse]:
    """Return recent analysis records filtered optionally by type or verdict."""
    stmt = select(AnalysisRecord).order_by(desc(AnalysisRecord.created_at), desc(AnalysisRecord.id))
    if analysis_type is not None:
        stmt = stmt.where(AnalysisRecord.analysis_type == analysis_type)
    if verdict is not None:
        stmt = stmt.where(AnalysisRecord.verdict == verdict)
    stmt = stmt.limit(limit)
    rows = db.scalars(stmt).all()
    return [record_to_schema(row) for row in rows]


def get_history_item(db: Session, record_id: int) -> HistoryItemResponse | None:
    """Fetch a single analysis history item by ID."""
    row = db.get(AnalysisRecord, record_id)
    if row is None:
        return None
    return record_to_schema(row)


def delete_history_item(db: Session, record_id: int) -> bool:
    """Delete an analysis record by ID, returning True if deleted."""
    row = db.get(AnalysisRecord, record_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True
