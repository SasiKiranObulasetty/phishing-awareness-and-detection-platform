"""Integration tests for phishing awareness quiz retrieval, grading, and persistence."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient


def test_quiz_questions_do_not_leak_answers(client: TestClient) -> None:
    resp = client.get("/quiz/questions")
    assert resp.status_code == 200
    questions = resp.json()
    assert len(questions) == 10
    for q in questions:
        assert "correct_option_index" not in q
        assert "explanation" not in q
        assert len(q["options"]) == 4


def test_quiz_grading_and_persistence(client: TestClient) -> None:
    quiz_seed = json.loads(
        (Path(__file__).resolve().parent.parent / "data" / "quiz_questions.json").read_text(
            encoding="utf-8"
        )
    )
    # Answer first 3 correctly, 4th deliberately wrong
    answers = [
        {"question_id": quiz_seed[0]["id"], "selected_option_index": quiz_seed[0]["correct_option_index"]},
        {"question_id": quiz_seed[1]["id"], "selected_option_index": quiz_seed[1]["correct_option_index"]},
        {"question_id": quiz_seed[2]["id"], "selected_option_index": quiz_seed[2]["correct_option_index"]},
        {
            "question_id": quiz_seed[3]["id"],
            "selected_option_index": (quiz_seed[3]["correct_option_index"] + 1) % 4,
        },
    ]

    submit_resp = client.post(
        "/quiz/submit",
        json={"participant_name": "Alex Rivera", "answers": answers},
    )
    assert submit_resp.status_code == 201
    graded = submit_resp.json()
    assert graded["participant_name"] == "Alex Rivera"
    assert graded["total_questions"] == 4
    assert graded["correct_count"] == 3
    assert graded["score_percent"] == 75
    assert graded["badge"] == "SOC Vigilant"
    assert graded["results"][3]["is_correct"] is False
    assert graded["results"][3]["explanation"]

    # Verify persistence in /api/quiz/attempts
    attempts_resp = client.get("/api/quiz/attempts")
    assert attempts_resp.status_code == 200
    attempts = attempts_resp.json()
    assert len(attempts) == 1
    assert attempts[0]["submission_id"] == graded["submission_id"]
    assert attempts[0]["score_percent"] == 75


def test_quiz_submit_rejects_invalid_inputs(client: TestClient) -> None:
    # Non-existent question ID -> 404
    missing_q = client.post(
        "/api/quiz/submit",
        json={
            "participant_name": "Tester",
            "answers": [{"question_id": "nonexistent-q", "selected_option_index": 0}],
        },
    )
    assert missing_q.status_code == 404

    # Out-of-range option index -> 400
    bad_opt = client.post(
        "/api/quiz/submit",
        json={
            "participant_name": "Tester",
            "answers": [{"question_id": "q1-reply-to-mismatch", "selected_option_index": 9}],
        },
    )
    assert bad_opt.status_code == 400

    # Duplicate question ID -> 400
    dup_q = client.post(
        "/api/quiz/submit",
        json={
            "participant_name": "Tester",
            "answers": [
                {"question_id": "q1-reply-to-mismatch", "selected_option_index": 1},
                {"question_id": "q1-reply-to-mismatch", "selected_option_index": 1},
            ],
        },
    )
    assert dup_q.status_code == 400

    # Empty answers -> 422
    empty_ans = client.post(
        "/api/quiz/submit",
        json={"participant_name": "Tester", "answers": []},
    )
    assert empty_ans.status_code == 422
