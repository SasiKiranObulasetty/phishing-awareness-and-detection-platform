"""Phishing awareness quiz seeding, retrieval, grading, and score persistence."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.config import DATA_DIR
from backend.models import QuizQuestion, QuizSubmission
from backend.schemas import (
    QuizAttemptSummary,
    QuizQuestionFeedback,
    QuizQuestionPublic,
    QuizSubmitRequest,
    QuizSubmitResponse,
)


def seed_quiz_questions(db: Session, json_path: Path | None = None) -> int:
    """Idempotently load curated quiz scenarios from JSON into SQLite."""
    target = json_path or (DATA_DIR / "quiz_questions.json")
    if not target.exists():
        return 0
    raw_items = json.loads(target.read_text(encoding="utf-8"))
    inserted = 0
    for item in raw_items:
        existing = db.get(QuizQuestion, item["id"])
        if existing is None:
            db.add(
                QuizQuestion(
                    id=item["id"],
                    category=item["category"],
                    difficulty=item["difficulty"],
                    prompt=item["prompt"],
                    artifact=item["artifact"],
                    options_json=json.dumps(item["options"]),
                    correct_option_index=int(item["correct_option_index"]),
                    explanation=item["explanation"],
                )
            )
            inserted += 1
    if inserted > 0:
        db.commit()
    return inserted


def list_public_questions(
    db: Session,
    category: str | None = None,
    difficulty: str | None = None,
    limit: int = 20,
) -> list[QuizQuestionPublic]:
    """Return quiz questions without exposing correct_option_index."""
    stmt = select(QuizQuestion)
    if category:
        stmt = stmt.where(QuizQuestion.category == category)
    if difficulty:
        stmt = stmt.where(QuizQuestion.difficulty == difficulty)
    stmt = stmt.limit(limit)
    rows = db.scalars(stmt).all()
    return [
        QuizQuestionPublic(
            id=row.id,
            category=row.category,
            difficulty=row.difficulty,
            prompt=row.prompt,
            artifact=row.artifact,
            options=json.loads(row.options_json),
        )
        for row in rows
    ]


def _score_to_badge(score_percent: int) -> str:
    if score_percent >= 90:
        return "Phishing Defender"
    if score_percent >= 70:
        return "SOC Vigilant"
    if score_percent >= 50:
        return "Awareness Apprentice"
    return "Needs Refresher Training"


def grade_and_save_submission(db: Session, payload: QuizSubmitRequest) -> QuizSubmitResponse:
    """Validate answers against stored quiz questions, grade, and persist attempt."""
    seen_ids: set[str] = set()
    feedback_items: list[QuizQuestionFeedback] = []
    correct_count = 0

    for answer in payload.answers:
        if answer.question_id in seen_ids:
            raise ValueError(f"Duplicate answer submitted for question '{answer.question_id}'.")
        seen_ids.add(answer.question_id)

        question = db.get(QuizQuestion, answer.question_id)
        if question is None:
            raise LookupError(f"Quiz question '{answer.question_id}' was not found.")

        options = json.loads(question.options_json)
        if answer.selected_option_index >= len(options):
            raise ValueError(
                f"Option index {answer.selected_option_index} is out of range for question '{answer.question_id}'."
            )

        is_correct = answer.selected_option_index == question.correct_option_index
        if is_correct:
            correct_count += 1

        feedback_items.append(
            QuizQuestionFeedback(
                question_id=question.id,
                category=question.category,
                selected_option_index=answer.selected_option_index,
                correct_option_index=question.correct_option_index,
                is_correct=is_correct,
                explanation=question.explanation,
            )
        )

    total = len(feedback_items)
    score_percent = round((correct_count / total) * 100) if total else 0
    badge = _score_to_badge(score_percent)

    submission = QuizSubmission(
        participant_name=payload.participant_name,
        total_questions=total,
        correct_count=correct_count,
        score_percent=score_percent,
        badge=badge,
        results_json=json.dumps([item.model_dump() for item in feedback_items]),
    )
    db.add(submission)
    db.commit()
    db.refresh(submission)

    return QuizSubmitResponse(
        submission_id=submission.id,
        participant_name=submission.participant_name,
        total_questions=submission.total_questions,
        correct_count=submission.correct_count,
        score_percent=submission.score_percent,
        badge=submission.badge,
        results=feedback_items,
        submitted_at=submission.submitted_at,
    )


def list_quiz_attempts(db: Session, limit: int = 20) -> list[QuizAttemptSummary]:
    """Return recent quiz submissions ordered newest first."""
    stmt = select(QuizSubmission).order_by(desc(QuizSubmission.submitted_at), desc(QuizSubmission.id)).limit(limit)
    rows = db.scalars(stmt).all()
    return [
        QuizAttemptSummary(
            submission_id=row.id,
            participant_name=row.participant_name,
            total_questions=row.total_questions,
            correct_count=row.correct_count,
            score_percent=row.score_percent,
            badge=row.badge,
            submitted_at=row.submitted_at,
        )
        for row in rows
    ]
