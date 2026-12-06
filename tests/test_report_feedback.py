import csv
import sqlite3
from contextlib import closing
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector.contract import Tactic
from app.detector.language import LANGUAGES
from app.detector.llm import Assessor
from app.detector.merge import merge
from app.report import (
    REPORT_BANK,
    REPORT_CHAKSHU,
    REPORT_CYBERCRIME,
    REPORT_PLACES,
    REPORT_UPI,
    scam_report,
)
from eval.run_eval import DatasetError, read_examples
from scripts.export_feedback_to_eval import export_feedback


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    with TestClient(api.app) as client:
        yield client


@pytest.mark.parametrize("verdict", ["likely_scam", "suspicious"])
def test_report_uses_only_short_exact_phrases(verdict):
    message = (
        "Pay now to keep your account. Call 06 1234 5678. Contact private@example.nl. "
        "See https://example.nl/path. This sentence is too long to use as an excerpt."
    )
    result = merge(message, None, language="nl", llm_status="not_configured").model_copy(update={
        "verdict": verdict,
        "tactics": [
            Tactic(name="urgency", quote=quote, why="Explanation")
            for quote in (
                "Pay now", "06 1234 5678", "private@example.nl", "https://example.nl/path", "example", "path",
                "This sentence is too long to use as an excerpt.", "Nonexistent words", message,
            )
        ],
    })
    report = scam_report(result, message)
    assert report.title == "Meld deze oplichting"
    assert report.text.splitlines() == [
        "Ik heb een bericht ontvangen dat mogelijk oplichting is.",
        "Waarschuwingstekens in het bericht",
        "• “Pay now”",
    ]
    assert "bankpas" in report.bank
    assert [link.url for link in report.links] == [
        "https://www.cybercrime.gov.in/",
        "https://sancharsaathi.gov.in/sfc",
    ]


@pytest.mark.parametrize("language", LANGUAGES)
def test_india_reporting_guidance_in_every_web_language(client, language):
    response = client.post("/check", json={"message": "Go to https://paypa1.com/.", "reply_language": language})
    assert response.status_code == 200
    report = response.json()["report"]
    cybercrime, chakshu = report["links"]
    assert cybercrime["label"] == "cybercrime.gov.in"
    assert "1930" in cybercrime["instruction"]
    assert chakshu["label"] == "sancharsaathi.gov.in/sfc"
    assert chakshu["url"] == "https://sancharsaathi.gov.in/sfc"
    assert "30" in chakshu["instruction"]
    if language != "en":
        assert report["places"] != REPORT_PLACES
        assert report["bank"] != REPORT_BANK
        assert report["upi"] != REPORT_UPI
        assert cybercrime["instruction"] != REPORT_CYBERCRIME
        assert chakshu["instruction"] != REPORT_CHAKSHU


def test_web_reports_follow_the_verdict_and_dutch_input(client, monkeypatch):
    message = "Uw pakket is onderweg. Ga naar https://paypa1.com/ om het te ontvangen."
    result = client.post("/check", json={"message": message}).json()
    assert result["language"] == "nl"
    assert result["report"]["title"] == "Meld deze oplichting"
    assert client.post("/check", json={"message": "Dinner is ready."}).json()["report"] is None

    rules_result = merge(message, None, language="nl", llm_status="not_configured")
    detector = AsyncMock(return_value=rules_result.model_copy(update={"verdict": "suspicious"}))
    monkeypatch.setattr(api, "detect", detector)
    assert client.post("/check", json={"message": message}).json()["report"]


def test_web_vote_only_exports_explicitly_shared_and_scrubbed_text(client, tmp_path, caplog):
    vote = {"submission": uuid4().hex, "verdict": "suspicious", "vote": "wrong", "language": "nl"}
    message = (
        "Bel +31 (0)6 12 34 56 78 of (020) 123-4567. Mail privé+test@example.nl, "
        r'"john.smith"@example.com, "two words"@example.net of "a\"b"@example.org.'
        "\nBedankt."
    )
    scrubbed = "Bel [phone] of [phone]. Mail [email], [email], [email] of [email].\nBedankt."
    for fields in ({"message": message}, {"message": message, "share": "true"}, {"share": True}):
        response = client.post("/feedback", json={**vote, **fields})
        assert response.status_code == 422
        assert response.json() == {"detail": "Invalid feedback."}

    db_path = client.app.state.feedback.path
    assert not db_path.exists()
    assert client.post("/feedback", json=vote).json() == {"shared": False}
    assert client.post("/feedback", json={**vote, "share": True, "message": message}).json() == {"shared": False}
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT verdict, vote FROM web_votes").fetchall() == [("suspicious", "wrong")]
        assert not db.execute("SELECT 1 FROM shared_feedback").fetchone()

    opt_in = {**vote, "submission": uuid4().hex, "share": True, "message": message}
    for _ in range(2):
        response = client.post("/feedback", json=opt_in)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {"shared": True}

    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT message FROM shared_feedback").fetchall() == [(scrubbed,)]
    export = tmp_path / "feedback-review.csv"
    export_feedback(db_path, export)
    with export.open(encoding="utf-8", newline="") as file:
        assert list(csv.DictReader(file)) == [{
            "text": scrubbed,
            "label": "needs_review", "type": "unknown", "source": "user-feedback",
            "verdict": "suspicious", "vote": "wrong", "language": "nl",
        }]
    assert b"example.nl" not in db_path.read_bytes()
    assert "example.nl" not in caplog.text
    with pytest.raises(DatasetError, match="requires a scam or legitimate label"):
        read_examples(export)
    export.write_text(export.read_text(encoding="utf-8").replace("needs_review", "scam"), encoding="utf-8")
    assert read_examples(export)[0].source == "user-feedback"
