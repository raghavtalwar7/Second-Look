import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from html import unescape
from io import BytesIO
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api, bot, feedback, vision
from app.detector.contract import Evidence
from app.detector.llm import Assessor, RawAssessment
from app.guardians import GuardianStore
from app.telegram_reply import units

SECRET_HEADER = "X-Telegram-Bot-Api-Secret-Token"
SECRET = "test-webhook-secret"
WEBHOOK = "/telegram/webhook"
CHAT_ID = 123456789
GUARDIAN_ID = 987654321


@pytest.fixture
def telegram(monkeypatch, tmp_path):
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-bot-token")
    monkeypatch.setenv("GUARDIAN_DB_PATH", str(tmp_path / "guardians.sqlite3"))
    monkeypatch.setattr(bot, "urlopen", Mock(side_effect=AssertionError("Unexpected Telegram API call")))
    request = bot.telegram_request
    monkeypatch.setattr(bot, "telegram_request", Mock(
        side_effect=lambda token, method, data: request(token, method, data) if method == "sendMessage" else True,
    ))
    provider = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(provider))
    with TestClient(api.app) as client:
        yield client, provider


def deliver_reply(client, *, chat_id=CHAT_ID, chat_type="private", update_id=1, **message):
    response = client.post(
        WEBHOOK,
        headers={SECRET_HEADER: SECRET},
        json={"update_id": update_id, "message": {"chat": {"id": chat_id, "type": chat_type}, **message}},
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    reply = response.json()
    assert (reply["method"], reply["chat_id"]) == ("sendMessage", chat_id)
    return reply


def deliver(client, **message):
    return deliver_reply(client, **message)["text"]


@pytest.mark.parametrize(("origin", "sender"), [
    (None, None),
    ({"type": "user", "sender_user": {"first_name": "PayPa1"}}, "PayPa1"),
    ({"type": "hidden_user", "sender_user_name": "Private name"}, None),
    ({"type": "channel", "chat": {"title": "Private channel", "username": "PayPa1"}}, "PayPa1"),
])
def test_forwarded_and_pasted_text_share_web_detector(telegram, monkeypatch, caplog, origin, sender):
    client, provider = telegram
    detector = AsyncMock(wraps=bot.detect)
    monkeypatch.setattr(bot, "detect", detector)
    message = "  Private order: go to https://PayPa1.com/pay.  "
    web_result = client.post("/check", json={"message": message, "sender": sender}).json()
    reply = deliver(client, text=message, forward_origin=origin, **{"from": {"first_name": "Person forwarding"}})

    provider.assert_awaited_once_with(message, "en")
    payload = detector.await_args.args[0]
    assert (payload.message, payload.sender) == (message, sender)
    assert web_result["verdict"] == "likely_scam"
    assert "scam_type" not in web_result
    assert reply.startswith("<b>🔴 Likely a scam</b>\n▰▰▰▰▱ 80%")
    assert "Uses a link that looks like a real website" in reply
    for tactic in web_result["tactics"]:
        assert f"<code>{tactic['quote']}</code>" in reply
        assert tactic["why"] in reply
    assert "Private order" not in reply + caplog.text
    assert "PayPa1.com" not in caplog.text


def test_safe_reply_has_a_score_and_action_buttons(telegram):
    client, _ = telegram
    reply = deliver_reply(client, text="Dinner is at seven.")
    assert reply["text"].startswith("<b>🟢 Likely safe</b>\n▱▱▱▱▱ 0%")
    assert "No clear warning signs found." in reply["text"]
    assert reply["parse_mode"] == "HTML"
    buttons = [button for row in reply["reply_markup"]["inline_keyboard"] for button in row]
    assert [button["text"] for button in buttons] == ["What to do", "I already clicked or paid", "👍 Right", "👎 Wrong"]
    assert all(1 <= len(button["callback_data"].encode()) <= 64 for button in buttons)


def test_reply_lists_each_tactic_and_escapes_exact_quotes(telegram):
    client, provider = telegram
    provider.return_value = RawAssessment(verdict="suspicious", scam_type="unknown", tactics=[
        {"name": "impersonation", "quote": "Support team"},
        {"name": "impersonation", "quote": "<b>Payroll & team</b>"},
        {"name": "reward", "quote": "bonus"},
        {"name": "trust_building", "quote": "our long history"},
        {"name": "channel_switch", "quote": "Get in touch"},
    ])
    text = "Support team and <b>Payroll & team</b> offer a bonus. Remember our long history? Get in touch."
    reply = deliver(client, text=text)
    assert reply.startswith("<b>🟠 Suspicious message</b>\n")
    assert [unescape(quote) for quote in re.findall(r"<code>(.*?)</code>", reply)] == [
        "Support team", "<b>Payroll & team</b>", "bonus", "our long history", "Get in touch",
    ]
    assert "<code>&lt;b&gt;Payroll &amp; team&lt;/b&gt;</code>" in reply
    assert "The message uses a claimed identity to gain your trust." in reply


@pytest.mark.parametrize("message", [
    {"sticker": {"file_id": "fake"}}, {"text": "/start"}, {"text": "/start@SecondLookBot demo"},
])
def test_non_text_and_start_explain_how_to_send_text(telegram, message):
    client, provider = telegram
    reply = deliver(client, **message)
    assert "Forward a text message, paste it here" in reply
    assert "Try this example: India Post" in reply
    assert "₹49" in reply
    assert "An AI service may receive your text or image." in reply
    bot.telegram_request.assert_not_called()
    provider.assert_not_awaited()


@pytest.mark.parametrize("text", ["  ", "x" * 8001])
def test_invalid_text_is_not_checked(telegram, text):
    client, provider = telegram
    assert "1 to 8,000 characters" in deliver(client, text=text)
    provider.assert_not_awaited()


def test_non_message_update_is_acknowledged(telegram):
    client, provider = telegram
    response = client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={"update_id": 2, "edited_message": {}})
    assert response.status_code == 200
    assert response.content == b""
    provider.assert_not_awaited()


def test_provider_timeout_still_uses_rules(telegram):
    client, provider = telegram
    provider.side_effect = httpx.ReadTimeout("provider detail")
    assert deliver(client, text="Go to https://paypa1.com/").startswith("<b>🔴 Likely a scam</b>")


def test_detector_failure_replies_without_logging_request_text(telegram, caplog):
    client, provider = telegram
    message = "Private test message"
    provider.side_effect = RuntimeError(message)
    reply = deliver(client, text=message)
    assert "I couldn't check this message." in reply
    assert message not in reply + caplog.text


@pytest.mark.parametrize("secret", [None, "incorrect", "é"])
def test_unauthenticated_updates_are_rejected_before_parsing(telegram, secret):
    client, provider = telegram
    headers = {SECRET_HEADER: secret.encode("latin-1")} if secret else {}
    assert client.post(WEBHOOK, headers=headers, content=b"invalid JSON").status_code == 403
    provider.assert_not_awaited()


def test_malformed_updates_return_fixed_error(telegram, caplog):
    client, provider = telegram
    private_text = "Private malformed message"
    response = client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={"message": {"text": private_text}})
    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid Telegram update."}
    assert private_text not in response.text + caplog.text
    provider.assert_not_awaited()


def test_webhook_is_disabled_without_secret(monkeypatch):
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "")
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    with TestClient(api.app) as client:
        assert client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={}).status_code == 503
        assert client.get("/health").status_code == 200


def invite(client):
    return deliver(client, text="/guardian").split("/link ")[1].split()[0]


def link_guardian(client):
    code = invite(client)
    reply = deliver(client, chat_id=GUARDIAN_ID, text=f"/link {code}")
    assert "linked as a guardian" in reply
    return code


def test_invite_is_private_one_time_and_replaced_by_new_code(telegram):
    client, provider = telegram
    stale = invite(client)
    code = invite(client)
    assert stale != code
    assert "can't be used" in deliver(client, chat_id=GUARDIAN_ID, text=f"/link {stale}")
    assert "can't be used" in deliver(client, text=f"/link {code}")
    assert "private chat" in deliver(client, chat_id=-100, chat_type="group", text=f"/link {code}")
    assert "private chat" in deliver(client, chat_id=-100, chat_type="group", text="/guardian")
    assert "linked as a guardian" in deliver(client, chat_id=GUARDIAN_ID, text=f"/link {code}")
    assert "can't be used" in deliver(client, chat_id=GUARDIAN_ID + 1, text=f"/link {code}")
    assert "already linked" in deliver(client, text="/guardian")
    provider.assert_not_awaited()
    bot.urlopen.assert_not_called()


def test_forwarded_link_command_does_not_redeem_or_share_code(telegram):
    client, provider = telegram
    code = invite(client)
    text = f"/link {code}"
    reply = deliver(client, chat_id=GUARDIAN_ID, text=text, forward_origin={"type": "hidden_user"})
    assert "Type the guardian command directly" in reply
    provider.assert_not_awaited()
    assert "linked as a guardian" in deliver(client, chat_id=GUARDIAN_ID, text=text)


def test_alert_uses_only_first_name_and_scam_type_and_keeps_text_out_of_storage(telegram, caplog):
    client, provider = telegram
    code = link_guardian(client)
    provider.return_value = RawAssessment(verdict="likely_scam", scam_type="bank", tactics=[
        {"name": "urgency", "quote": "Act now"},
        {"name": "sensitive_information_request", "quote": "Send your PIN"},
    ])
    bot.urlopen.side_effect = lambda *_args, **_kwargs: BytesIO(b'{"ok": true}')
    message = {
        "text": "Act now! Send your PIN. Private case ref 1xt9q.",
        "from": {"first_name": "Ava", "last_name": "Private surname"},
        "forward_origin": {"type": "user", "sender_user": {"first_name": "Original sender"}},
    }
    for _ in range(2):
        assert deliver(client, update_id=42, **message).startswith("<b>🔴 Likely a scam</b>")

    bot.urlopen.assert_called_once()
    request = bot.urlopen.call_args.args[0]
    assert request.full_url == "https://api.telegram.org/bottest-bot-token/sendMessage"
    assert json.loads(request.data) == {
        "chat_id": GUARDIAN_ID,
        "text": "Ava received a likely scam (bank). You may want to check in.",
        "link_preview_options": {"is_disabled": True},
    }
    path = client.app.state.guardians.path
    with closing(sqlite3.connect(path)) as db:
        assert [column[1] for column in db.execute("PRAGMA table_info(guardians)")] == [
            "user_id", "guardian_id", "code",
        ]
        assert db.execute("SELECT * FROM guardians").fetchall() == [(CHAT_ID, GUARDIAN_ID, None)]
    for private in (message["text"], "1xt9q", "Send your PIN", "Original sender", "Private surname", code):
        assert private.encode() not in path.read_bytes()
        assert private not in caplog.text


@pytest.mark.parametrize("unlink_chat", [CHAT_ID, GUARDIAN_ID])
def test_either_side_can_unlink_and_stop_alerts(telegram, unlink_chat):
    client, _ = telegram
    code = link_guardian(client)
    assert "removed" in deliver(client, chat_id=unlink_chat, text="/unlink")
    assert "can't be used" in deliver(client, chat_id=GUARDIAN_ID, text=f"/link {code}")
    assert deliver(client, text="Go to https://paypa1.com/").startswith("<b>🔴 Likely a scam</b>")
    assert "don't have" in deliver(client, text="/unlink")
    link_guardian(client)
    bot.urlopen.assert_not_called()


def test_unlink_cancels_pending_invite(telegram):
    client, _ = telegram
    code = invite(client)
    assert "removed" in deliver(client, text="/unlink")
    assert "can't be used" in deliver(client, chat_id=GUARDIAN_ID, text=f"/link {code}")


def test_concurrent_redemptions_link_only_one_guardian_and_persist_to_disk(tmp_path):
    path = tmp_path / "guardians.sqlite3"
    store = GuardianStore(path)
    code = store.issue_code(CHAT_ID)
    assert code is not None
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(store.link, code, GUARDIAN_ID)
        second = executor.submit(store.link, code, GUARDIAN_ID + 1)
        outcomes = [first.result(), second.result()]
    assert outcomes.count(True) == 1
    assert GuardianStore(path).guardian_for(CHAT_ID) == GUARDIAN_ID + outcomes.index(True)


def test_guardian_commands_need_token_but_bot_can_still_check_messages(telegram):
    client, _ = telegram
    client.app.state.telegram_bot_token = ""
    assert "aren't available" in deliver(client, text="/guardian")
    reply = deliver(client, text="Go to https://paypa1.com/")
    assert reply.startswith("<b>🔴 Likely a scam</b>")
    assert "<b>What to do</b>" in reply
    assert not client.app.state.guardians.path.exists()
    bot.urlopen.assert_not_called()


def test_linked_guardian_is_not_alerted_for_lower_verdicts_or_group_messages(telegram):
    client, provider = telegram
    link_guardian(client)
    assert deliver(client, text="Dinner is at seven.").startswith("<b>🟢 Likely safe</b>")
    provider.side_effect = httpx.ReadTimeout("provider detail")
    assert "Only basic checks ran." in deliver(client, text="Different dinner plans.")
    reply = deliver(client, text="Your card was blocked. Call +1 202 555 0143.")
    assert reply.startswith("<b>🟠 Suspicious message</b>")
    assert "Only basic checks ran." in reply
    assert "Asks you to use a link or contact" in reply
    assert deliver(client, chat_type="group", text="Go to https://paypa1.com/").startswith("<b>🔴 Likely a scam</b>")
    bot.urlopen.assert_not_called()


def test_failed_rules_only_alert_keeps_user_reply_and_does_not_log_api_details(telegram, caplog):
    client, provider = telegram
    link_guardian(client)
    provider.side_effect = httpx.ReadTimeout("provider detail")
    bot.urlopen.side_effect = TimeoutError("Private API error test-bot-token")
    reply = deliver(client, text="Your parcel is held. Go to https://paypa1.com/", **{"from": {"first_name": "Ava"}})
    assert reply.startswith("<b>🔴 Likely a scam</b>")
    assert "(parcel delivery)" in json.loads(bot.urlopen.call_args.args[0].data)["text"]
    assert "Telegram guardian alert could not be sent." in caplog.text
    assert "test-bot-token" not in caplog.text


@pytest.mark.parametrize("as_document", [False, True])
def test_forwarded_photo_is_downloaded_and_checked(telegram, monkeypatch, as_document):
    client, provider = telegram
    image = b"\xff\xd8\xfftest image"
    message = "Private screenshot text. Go to https://paypa1.com/."
    fetch = bot.urlopen
    fetch.side_effect = [
        BytesIO(b'{"ok":true,"result":{"file_path":"photos/file_1.jpg"}}'),
        BytesIO(image),
    ]
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini")
    transcribe = AsyncMock(return_value=message)
    monkeypatch.setattr(vision, "gemini_transcription", transcribe)

    reply = deliver(
        client,
        **({"document": {"file_id": "full", "mime_type": "image/jpeg"}} if as_document else {
            "photo": [{"file_id": "thumb", "width": 90, "height": 90}, {"file_id": "full", "width": 400, "height": 600}],
        }),
        forward_origin={"type": "hidden_user"},
        caption="Caption should not replace the extracted text",
    )
    assert reply.startswith("<b>🔴 Likely a scam</b>")
    assert message not in reply
    assert json.loads(fetch.call_args_list[0].args[0].data) == {"file_id": "full"}
    assert fetch.call_args_list[1].args[0] == "https://api.telegram.org/file/bottest-bot-token/photos/file_1.jpg"
    transcribe.assert_awaited_once()
    provider.assert_awaited_once_with(message, "en")


@pytest.mark.parametrize("size_known", [False, True])
def test_oversize_photo_is_rejected_before_detection(telegram, monkeypatch, size_known):
    client, provider = telegram
    read = AsyncMock()
    monkeypatch.setattr(vision.ScreenshotReader, "read", read)
    fetch = bot.urlopen
    photo = {"file_id": "full"}
    if size_known:
        photo["file_size"] = vision.MAX_IMAGE_BYTES + 1
    else:
        fetch.side_effect = [
            BytesIO(b'{"ok":true,"result":{"file_path":"photos/file_1.jpg"}}'),
            BytesIO(b"x" * (vision.MAX_IMAGE_BYTES + 10)),
        ]
    assert "up to 2 MB" in deliver(client, photo=[photo])
    assert fetch.call_count == (0 if size_known else 2)
    read.assert_not_awaited()
    provider.assert_not_awaited()


def test_unavailable_photo_returns_safe_error(telegram):
    client, provider = telegram
    bot.urlopen.side_effect = [BytesIO(b'{"ok":false,"description":"private Telegram detail"}')]
    reply = deliver(client, photo=[{"file_id": "missing"}])
    assert "Couldn't get the photo from Telegram" in reply
    assert "private Telegram detail" not in reply
    provider.assert_not_awaited()


@pytest.mark.parametrize(("mime", "text"), [
    ("image/png", "up to 2 MB"),
    ("application/pdf", "Forward a text message"),
])
def test_document_mime_and_size_are_checked_before_downloading(telegram, mime, text):
    client, provider = telegram
    reply = deliver(client, document={
        "file_id": "full", "mime_type": mime, "file_size": vision.MAX_IMAGE_BYTES + 1,
    })
    assert text in reply
    bot.urlopen.assert_not_called()
    provider.assert_not_awaited()


def test_link_findings_appear_in_reply_without_automatic_previews(telegram, monkeypatch):
    client, _ = telegram
    inspector = Mock(inspect=AsyncMock(return_value=[
        (Evidence(check="link_destination", detail="Link goes to parcel.example."), 0.0),
        (Evidence(check="domain_age", detail="parcel.example was registered 3 days ago."), 0.45),
        (Evidence(check="safe_browsing_clear", detail="No known threats for parcel.example."), 0.0),
    ]))
    monkeypatch.setattr(api.app.state, "links", inspector)
    response = client.post(
        WEBHOOK,
        headers={SECRET_HEADER: SECRET},
        json={"message": {"chat": {"id": CHAT_ID}, "text": "See https://parcel.example/"}},
    )
    reply = response.json()
    assert reply["text"].startswith("<b>🟠 Suspicious message</b>")
    assert (
        "<b>Link checks</b>\n• Link goes to parcel.example.\n"
        "• parcel.example was registered 3 days ago.\n• No known threats for parcel.example."
    ) in reply["text"]
    assert reply["link_preview_options"] == {"is_disabled": True}


def strip_reply_tags(text):
    return unescape(re.sub(r"</?(?:b|code|pre|a)(?: href=\"[^\"]*\")?>", "", text))


def press_button(client, reply, label, query_id="query"):
    button = next(
        button for row in reply["reply_markup"]["inline_keyboard"] for button in row if button["text"] == label
    )
    text = reply["text"]
    entities = reply.get("entities", [])
    if reply.get("parse_mode") == "HTML":
        heading = text.splitlines()[0].removeprefix("<b>").removesuffix("</b>")
        entities = [{"type": "bold", "offset": 0, "length": len(heading.encode("utf-16-le")) // 2}]
        if report := re.search(r"<pre>(.*?)</pre>", text, flags=re.DOTALL):
            entities.append({
                "type": "pre", "offset": units(strip_reply_tags(text[:report.start()])),
                "length": units(unescape(report[1])),
            })
        text = strip_reply_tags(text)
    response = client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={
        "callback_query": {
            "id": query_id,
            "data": button["callback_data"],
            "message": {"chat": {"id": CHAT_ID}, "message_id": 37, "text": text, "entities": entities},
        },
    })
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    return response.json()


def test_tip_buttons_edit_the_same_message_with_web_guidance(telegram):
    client, provider = telegram
    provider.return_value = RawAssessment(verdict="likely_scam", scam_type="bank", tactics=[
        {"name": "urgency", "quote": "Act now"},
        {"name": "sensitive_information_request", "quote": "Send your login code"},
    ])
    message = "Act now! Send your login code."
    web_result = client.post("/check", json={"message": message}).json()
    initial = deliver_reply(client, text=message)
    summary = strip_reply_tags(initial["text"])
    steps = press_button(client, initial, "What to do")
    assert (steps["method"], steps["chat_id"], steps["message_id"]) == ("editMessageText", CHAT_ID, 37)
    assert steps["text"].startswith(summary + "\n\nWhat to do\n")
    assert steps["entities"][-1] == {
        "type": "bold", "offset": len(summary.encode("utf-16-le")) // 2 + 2, "length": len("What to do"),
    }
    assert all(step in steps["text"] for step in web_result["next_steps"])
    bot.telegram_request.assert_called_with("test-bot-token", "answerCallbackQuery", {"callback_query_id": "query"})

    aftermath = press_button(client, steps, "I already clicked or paid")
    assert aftermath["text"].startswith(summary + "\n\nI already clicked or paid\n")
    assert all(step in aftermath["text"] for step in web_result["aftermath"])
    assert len(aftermath["entities"]) == 3
    closed = press_button(client, aftermath, "Close tips")
    assert closed["text"] == summary
    assert len(closed["entities"]) == 2
    provider.assert_awaited_once_with(message, "en")


@pytest.mark.parametrize(("label", "vote"), [("👍 Right", "right"), ("👎 Wrong", "wrong")])
def test_vote_edits_keyboard_and_records_only_verdict_and_vote(telegram, caplog, label, vote):
    client, _ = telegram
    text = "Private reference 19275. Go to https://paypa1.com/"
    initial = deliver_reply(client, text=text)
    assert text not in json.dumps(initial["reply_markup"])
    for query_id in ("first", "retry"):
        edit = press_button(client, initial, label, query_id=query_id)
        assert (edit["method"], edit["chat_id"], edit["message_id"]) == ("editMessageReplyMarkup", CHAT_ID, 37)
        buttons = [button["text"] for row in edit["reply_markup"]["inline_keyboard"] for button in row]
        assert buttons == ["What to do", "I already clicked or paid", "Yes, share message", "Copy report"]
        bot.telegram_request.assert_called_with("test-bot-token", "answerCallbackQuery", {
            "callback_query_id": query_id, "text": "Thanks for your feedback.",
        })

    path = client.app.state.guardians.path
    with closing(sqlite3.connect(path)) as db:
        assert [column[1] for column in db.execute("PRAGMA table_info(telegram_votes)")] == ["verdict", "vote"]
        assert db.execute("SELECT verdict, vote FROM telegram_votes").fetchall() == [("likely_scam", vote)]
    assert b"19275" not in path.read_bytes()
    assert "19275" not in caplog.text
    assert not client.app.state.feedback.path.exists()


def test_telegram_share_is_separate_and_anonymous(telegram, caplog):
    client, _ = telegram
    message = "Go to https://paypa1.com/. Call +31 (0)6 12 34 56 78 or email person+test@example.nl."
    initial = deliver_reply(client, text=message)
    assert "Share this message anonymously to improve the checker?" in initial["text"]
    assert "https://www.cybercrime.gov.in/" in initial["text"]
    assert "https://sancharsaathi.gov.in/sfc" in initial["text"]
    vote = press_button(client, initial, "👎 Wrong")
    assert not client.app.state.feedback.path.exists()
    voted = {**initial, "reply_markup": vote["reply_markup"]}
    copy = next(button for row in voted["reply_markup"]["inline_keyboard"] for button in row if "copy_text" in button)
    assert copy["copy_text"]["text"].startswith("I received a message")
    assert "paypa1" not in copy["copy_text"]["text"]
    share = press_button(client, voted, "Yes, share message")
    assert share["method"] == "editMessageReplyMarkup"
    assert press_button(client, voted, "Yes, share message")["method"] == "answerCallbackQuery"
    with closing(sqlite3.connect(client.app.state.feedback.path)) as db:
        assert db.execute("SELECT message, verdict, vote, language FROM shared_feedback").fetchall() == [
            ("Go to https://paypa1.com/. Call [phone] or email [email].", "likely_scam", "wrong", "en"),
        ]
    assert b"person+test" not in client.app.state.feedback.path.read_bytes()
    assert "person+test" not in caplog.text


def test_telegram_group_has_no_offer_and_dutch_report_is_localized(telegram):
    client, _ = telegram
    initial = deliver_reply(
        client, chat_type="group",
        text="Antwoord in het Nederlands: Uw pakket blijft liggen. Betaal via https://paypa1.com/.",
    )
    assert "Meld deze oplichting" in initial["text"]
    assert "Bel je bank via het nummer op je bankpas of in de officiële app." in initial["text"]
    assert "Dit bericht anoniem delen" not in initial["text"]
    vote = press_button(client, initial, "👍 Klopt")
    assert [button["text"] for row in vote["reply_markup"]["inline_keyboard"] for button in row] == [
        "Wat kun je doen?", "Ik heb al geklikt of betaald", "Melding kopiëren",
    ]


def test_hinglish_telegram_report_includes_india_steps_in_latin_script(telegram, monkeypatch):
    client, _ = telegram
    monkeypatch.setattr(client.app.state, "assessor", Assessor(None))
    initial = deliver_reply(
        client, text="PhonePe cashback paane ke liye collect request approve karo. UPI PIN daalo.",
    )
    reply = initial["text"]
    assert "Scam ho sakta hai" in reply
    assert "1930 par call karein" in reply
    assert "30 din ke andar Chakshu" in reply
    assert "bank ki official app" in reply
    assert "Apni UPI app mein fraud ki report karein" in reply


def test_telegram_expired_offer_keeps_the_vote_without_enabling_sharing(telegram, monkeypatch):
    client, _ = telegram
    monkeypatch.setattr(feedback, "FEEDBACK_TTL", 0)
    initial = deliver_reply(client, text="Dinner is at seven.")
    vote = press_button(client, initial, "👍 Right")
    assert vote["method"] == "editMessageReplyMarkup"
    assert len(vote["reply_markup"]["inline_keyboard"]) == 2
    assert not client.app.state.feedback.path.exists()


def test_vote_can_be_retried_after_storage_failure(telegram, monkeypatch, caplog):
    client, _ = telegram
    store = client.app.state.guardians
    record = store.record_vote
    monkeypatch.setattr(store, "record_vote", Mock(side_effect=sqlite3.OperationalError("private database path")))
    initial = deliver_reply(client, text="Dinner is at seven.")
    failed = press_button(client, initial, "👍 Right")
    assert failed == {
        "method": "answerCallbackQuery", "callback_query_id": "query", "text": "Couldn't save your vote. Try again.",
    }
    assert "private database path" not in caplog.text
    monkeypatch.setattr(store, "record_vote", record)
    assert press_button(client, initial, "👍 Right")["method"] == "editMessageReplyMarkup"


def test_typing_is_sent_before_detection_and_without_message_text(telegram):
    client, provider = telegram

    async def assess(_message, _language):
        bot.telegram_request.assert_called_once_with(
            "test-bot-token", "sendChatAction", {"chat_id": CHAT_ID, "action": "typing"},
        )
        return RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[])

    provider.side_effect = assess
    assert "Likely safe" in deliver(client, text="Private message.")


def test_telegram_switches_languages_and_remembers_context_per_chat(telegram):
    client, _ = telegram
    spanish = deliver_reply(client, text="¿Me puedes decir si este mensaje parece seguro?")
    french = deliver_reply(client, text="Cette annonce semble vraiment étrange.")
    unclear = deliver_reply(client, text="1234")
    other_chat = deliver_reply(client, chat_id=CHAT_ID + 1, text="1234")

    assert "Probablemente seguro" in spanish["text"]
    assert "Probablement sûr" in french["text"]
    assert "Probablement sûr" in unclear["text"]
    assert "Likely safe" in other_chat["text"]


def test_localized_telegram_buttons_keep_the_original_result_language(telegram):
    client, _ = telegram
    message = "Pay the invoice immediately."
    web_result = client.post("/check", json={"message": message, "reply_language": "es"}).json()
    spanish = deliver_reply(client, text=f"Please reply in Spanish: {message}")
    assert "Mensaje sospechoso" in spanish["text"]
    assert "<code>Pay the invoice</code>" in spanish["text"]
    assert web_result["tactics"][0]["why"] in spanish["text"]

    deliver_reply(client, text="Thank you for checking that message.")
    steps = press_button(client, spanish, "Qué hacer")
    assert "\n\nQué hacer\n" in steps["text"]
    assert all(step in steps["text"] for step in web_result["next_steps"])
    aftermath = press_button(client, steps, "Ya hice clic o pagué")
    assert all(step in aftermath["text"] for step in web_result["aftermath"])


def test_telegram_switches_to_hindi_and_keeps_follow_up_guidance_in_hindi(telegram):
    client, _ = telegram
    english = deliver_reply(client, text="Could you check this message for me?")
    hindi = deliver_reply(client, text="हिंदी में जवाब दें: Pay the invoice immediately.")
    unclear = deliver_reply(client, text="1234")

    assert "Likely safe" in english["text"]
    assert "<b>🟠 संदिग्ध संदेश</b>" in hindi["text"]
    assert "<code>Pay the invoice</code>" in hindi["text"]
    assert "संभवतः सुरक्षित" in unclear["text"]
    steps = press_button(client, hindi, "क्या करें")
    assert "जवाब देने, लिंक खोलने" in steps["text"]
