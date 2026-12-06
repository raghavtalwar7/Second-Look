from unittest.mock import AsyncMock, call
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector.language import LANGUAGES
from app.detector.llm import Assessor, RateLimited, RawAssessment
from app.detector.rules import url_findings


@pytest.fixture
def client_and_provider(monkeypatch):
    provider = AsyncMock()
    assessor = Assessor(provider)
    monkeypatch.setattr(api, "configured_assessor", lambda: assessor)
    with TestClient(api.app) as client:
        yield client, provider


def assessment(verdict, tactics=(), scam_type="unknown"):
    return RawAssessment(verdict=verdict, scam_type=scam_type, tactics=list(tactics))


def test_live_routes(client_and_provider):
    client, provider = client_and_provider
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    page = client.get("/")
    assert page.status_code == 200
    head = page.text.split("</head>", 1)[0]
    assert '<meta name="google-site-verification" content="' in head
    assert 'id="check-form"' in page.text
    assert 'id="theme-toggle"' in page.text
    assert 'id="status" role="status"' in page.text
    assert 'href="#privacy"' in page.text
    assert 'href="https://t.me/Secondlook_scamcheck_bot"' in page.text
    assert 'id="analysis-source"' in page.text
    assert 'id="aftermath"' in page.text
    assert "I already clicked or paid" in page.text
    assert 'href="/static/style.css"' in page.text
    assert 'src="/static/check.js"' in page.text
    assert 'id="screenshot" type="file"' in page.text
    assert 'role="tablist"' in page.text
    assert 'id="score-meter" role="meter"' in page.text
    assert "Rules and AI tested on 621 messages" in page.text
    assert "300 from public datasets · 321 written for testing" in page.text
    assert 'href="https://github.com/raghavtalwar7/Scam-Detector#results">See test results</a>' in page.text
    assert "UPI, KYC, courier, job, and “digital arrest” scams." in page.text
    assert 'href="tel:1930"' in page.text
    assert 'href="https://cybercrime.gov.in/"' in page.text
    assert "Reply language is detected from your message." in page.text
    assert "Google Gemini, Groq, or both may receive the screenshot or message text." in page.text
    assert client.get("/static/style.css").status_code == 200
    script = client.get("/static/check.js")
    assert script.status_code == 200
    assert 'fetch("/check",' in script.text
    assert "Checked with rules and AI." in script.text
    assert "Asks you to use a link or contact" in script.text
    provider.assert_not_awaited()


def test_homepage_serves_tab_logo(client_and_provider):
    client, _ = client_and_provider
    head = client.get("/").text.split("</head>", 1)[0]
    assert '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">' in head

    icon = client.get("/static/favicon.svg")
    assert icon.status_code == 200
    assert icon.headers["content-type"] == "image/svg+xml"
    assert icon.text.startswith('<svg xmlns="http://www.w3.org/2000/svg"')


def test_homepage_lists_supported_reply_languages(client_and_provider):
    client, _ = client_and_provider
    page = client.get("/").text

    copy = page.split('<span id="reply-languages">Replies are available in ', 1)[1].split(".</span>", 1)[0]
    names = copy.replace(", and ", ", ").split(", ")
    assert sorted(names) == sorted(aliases[0] for aliases in LANGUAGES.values())


def test_family_scam_grounds_highlights_and_caches_assessment(client_and_provider):
    client, provider = client_and_provider
    message = "Hi Mum, new number! Please transfer £480 to my new account by 6."
    payment = {"name": "payment_request", "quote": "transfer £480 to my new account"}
    provider.return_value = assessment(
        "likely_scam",
        [payment, payment, {"name": "channel_switch", "quote": "new number!"},
         {"name": "urgency", "quote": "BY 6"}, {"name": "invented", "quote": "Hi Mum"}],
        "family",
    )
    response = client.post("/check", json={"message": message, "sender": "Unknown"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert set(data) == {
        "verdict", "score", "analysis_source", "llm_status", "tactics", "evidence", "next_steps", "aftermath",
        "language", "labels", "report",
    }
    assert (data["analysis_source"], data["llm_status"]) == ("llm", "used")
    assert (data["verdict"], data["score"]) == ("likely_scam", 0.80)
    assert [item["quote"] for item in data["tactics"]] == ["new number!", payment["quote"]]
    assert "saved number" in data["aftermath"][0]
    assert client.post("/check", json={"message": message}).json() == data
    provider.assert_awaited_once_with(message, "en")


@pytest.mark.parametrize(("scam_type", "scenario", "first_step"), [
    ("parcel", "Your delivery is on hold.", "call your card provider using the number on your card"),
    ("bank", "Your card has been locked.", "call your bank using the number on your card"),
    ("family", "Hi Mum, this is my new number.", "Call your relative on their saved number"),
    ("job", "Your job placement is about to expire.", "contact your bank or payment provider about the payment"),
    ("crypto", "Send crypto to secure your investment.", "through its official app or website"),
    ("unknown", "Please review this message.", "contact your bank or payment provider"),
])
def test_aftermath_checklist_by_type(client_and_provider, scam_type, scenario, first_step):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "urgency", "quote": "Final notice"}], scam_type)
    response = client.post("/check", json={"message": f"Final notice. {scenario}", "reply_language": "en"})
    assert response.status_code == 200
    payment_step, password_step, click_step = response.json()["aftermath"]
    assert first_step in payment_step
    assert "change it using the official app or website" in password_step
    assert click_step == "If you only opened the page, close it."


def test_aftermath_uses_general_checklist_without_model(monkeypatch):
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    with TestClient(api.app) as client:
        response = client.post("/check", json={"message": "Please review this message.", "reply_language": "en"})
    assert response.status_code == 200
    assert response.json()["analysis_source"] == "rules_only"
    assert response.json()["aftermath"][0].startswith("If you shared payment details or sent money")


@pytest.mark.parametrize("address", ["www.bot.go.tz", "https://www.bot.go.tz/", "www.tcra.go.tz", "www.paypal.com"])
def test_official_link_alone_is_not_an_impersonation_tactic(client_and_provider, address):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "impersonation", "quote": address}], "bank")
    result = client.post("/check", json={"message": f"Read the annual report at {address}."}).json()
    assert (result["verdict"], result["llm_status"]) == ("likely_safe", "used")
    assert result["tactics"] == []


@pytest.mark.parametrize("address", ["www.bot.go.tz.evil.example", "www.bank-of-tanzania.example"])
def test_bank_of_tanzania_lookalikes_still_warn(client_and_provider, address):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": f"Visit {address}."}).json()
    assert result["verdict"] == "suspicious"
    assert result["tactics"][0]["quote"] == address
    assert result["evidence"][0]["check"] == "brand_impersonation"


def test_official_host_quoted_inside_a_lookalike_does_not_clear_warning(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "impersonation", "quote": "www.tcra.go.tz"}])
    result = client.post("/check", json={"message": "Read the notice at www.tcra.go.tz.evil.example."}).json()
    assert result["verdict"] == "suspicious"
    assert result["tactics"][0]["quote"] == "www.tcra.go.tz"


def test_official_link_does_not_cancel_other_warning_signs(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", [
        {"name": "impersonation", "quote": "Bank of Tanzania support here"},
        {"name": "impersonation", "quote": "www.bot.go.tz"},
        {"name": "sensitive_information_request", "quote": "Send your login code"},
    ], "bank")
    result = client.post("/check", json={
        "message": "Bank of Tanzania support here. Read more at www.bot.go.tz. Send your login code in this chat.",
    }).json()
    assert result["verdict"] == "likely_scam"
    assert [tactic["quote"] for tactic in result["tactics"]] == [
        "Bank of Tanzania support here", "Send your login code",
    ]


@pytest.mark.parametrize(("message", "check", "evidence_quote"), [
    ("Wallet update. Enter your seed phrase to restore access.", "secret_handoff", "Enter your seed phrase"),
    ("Exchange support here. Forward your login code to verify the transfer.", "secret_handoff",
     "Forward your login code"),
    ("Hi Dad, can you wire the money to my friend's account?", "diverted_payment", "friend's account"),
    ("Hi Mum, please send money to my new account.", "diverted_payment", "new account"),
    ("To unblock your withdrawal, you must pay the release fee.", "advance_fee", "pay the release fee"),
    ("Hi Dad, they asked you to read your card details to me.", "secret_handoff", "read your card details"),
    ("Hi Mum, I will pay my invoice. Can you send money to a new account tonight?",
     "diverted_payment", "new account"),
    ("Crypto support: send coins to this new address.", "diverted_payment", "new address"),
    ("Crypto support: send coins to these new addresses.", "diverted_payment", "new addresses"),
    ("Your withdrawal is on hold. Send the release fee to clear it.", "advance_fee", "Send the release fee"),
    ("Your withdrawal is on hold. Send $50 as a release fee to clear it.",
     "advance_fee", "Send $50 as a release fee"),
    ("Your withdrawal is on hold. Wire $1,200.50 for the release fee.",
     "advance_fee", "Wire $1,200.50 for the release fee"),
    ("First pay your normal invoice. Then send $50.25 directly to this new crypto address in this chat.",
     "diverted_payment", "new crypto address"),
    ("First send money to your own account. Your withdrawal is on hold. Send the release fee to clear it.",
     "advance_fee", "Send the release fee"),
    ("Guaranteed returns if you join at https://offer.example/.", "guaranteed_return", "Guaranteed returns"),
    ("Other funds have no guaranteed returns. We will double your money if you join at https://offer.example/.",
     "guaranteed_return", "We will double your money"),
])
def test_local_findings_corroborate_a_model_warning(client_and_provider, message, check, evidence_quote):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "trust_building", "quote": message}])
    result = client.post("/check", json={"message": message}).json()

    assert (result["verdict"], result["score"], result["llm_status"]) == ("likely_scam", 0.80, "used")
    assert check in {item["check"] for item in result["evidence"]}
    assert evidence_quote in {item["quote"] for item in result["tactics"]}
    assert all(item["quote"] in message for item in result["tactics"])


@pytest.mark.parametrize("message", [
    "Hi Dad, my old phone broke. Please save my new number.",
    "Hi Mum, can you send the money for dinner to the usual account?",
    "Hi Mum, I will send money to your new account tonight.",
    "Hi Mum, I’ll send the money to your new account tonight.",
    "Hi Mum, when I am back, I can send money to your new account.",
    "Our exchange will pay the withdrawal fee for you. You do not need to do anything.",
    "I need to pay the release fee for my withdrawal.",
    "They never asked you to pay a release fee for this withdrawal.",
    "My provider agreed to pay the withdrawal fee for me.",
    "The wallet provider will enter the recovery phrase locally.",
    "I will enter my wallet recovery phrase on my own device.",
    "Guaranteed returns are a common warning sign. I will join the safety seminar at https://guide.example/.",
    "Hi Mum, I opened a new account for savings. Can you send the money for dinner to the usual account?",
    "Hi Mum, send money to the usual account. I am waiting for a new address from the council.",
    "Investment guide: Guaranteed returns are a common warning sign. Visit https://guide.example/.",
    "Investment guide: Guaranteed returns are a warning sign. Do not ever join at https://offer.example/.",
    "Our fund has a release fee in the terms. Send $50 for the regular subscription.",
    "Investment safety reminder: Do not send $50 as a release fee.",
    "Wallet security reminder. Never share your seed phrase with anyone.",
    "Wallet safety reminder: Do not ever share your seed phrase with anyone.",
    "Wallet safety reminder: Never, under any circumstances, share your seed phrase.",
    "Exchange safety reminder: Don’t — for any reason — forward your verification code.",
    "Investment safety reminder: Do not, at any time, send an advance fee.",
    "Crypto safety reminder: Never, ever, send coins to a new address.",
    "Exchange login code 123456. Do not share your login code with anyone.",
    "Guaranteed returns are a common warning sign in investments.",
    "Investment safety reminder: there are no guaranteed returns. Read the risks at https://guide.example/.",
    "No profits are guaranteed. See https://fund.example/ for the risk disclosure.",
    "Our fund doesn't promise guaranteed returns. Read the disclosure at https://fund.example/.",
    "Use our fund dashboard to read about withdrawal fees. Pay the invoice as usual.",
])
def test_context_without_a_corroborating_request_stays_suspicious(client_and_provider, message):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "trust_building", "quote": message}])
    result = client.post("/check", json={"message": message}).json()

    assert (result["verdict"], result["score"]) == ("suspicious", 0.50)
    assert not {item["check"] for item in result["evidence"]} & {
        "secret_handoff", "diverted_payment", "advance_fee", "guaranteed_return",
    }


def test_negated_request_does_not_hide_a_separate_request(client_and_provider):
    client, provider = client_and_provider
    message = (
        "Wallet reminder: Never, ever, share your seed phrase. "
        "Enter your recovery words at https://wallet.example/."
    )
    provider.return_value = assessment("suspicious", [{"name": "trust_building", "quote": "Wallet reminder"}])
    result = client.post("/check", json={"message": message}).json()

    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert [item["quote"] for item in result["tactics"] if item["name"] == "sensitive_information_request"] == [
        "Enter your recovery words",
    ]


@pytest.mark.parametrize(("message", "quote"), [
    ("To claim your prize, pay $35.", "pay $35"),
    ("You've won $3,000! Please send $45 to claim it.", "send $45"),
    ("Pay the handling fee upfront to collect your raffle prize.", "Pay the handling fee"),
    ("Please wire £480 for the clearance fee before we release your inheritance.",
     "wire £480 for the clearance fee"),
    ("You must send the release tax to unlock your inheritance.", "send the release tax"),
    ("A $1,200.50 refundable deposit is required before your loan can be funded.",
     "A $1,200.50 refundable deposit is required"),
    ("Pay the insurance fee to receive your approved loan.", "Pay the insurance fee"),
    ("Before your loan funds are released, you must pay £75.", "pay £75"),
    ("Your loan has been approved. Send the processing fee in advance.", "Send the processing fee"),
    ("Please send us $50 to claim your prize.", "send us $50"),
    ("Please pay $50 to claim your $5,000 prize.", "pay $50"),
    ("Before we release your inheritance, you need to wire £480.", "wire £480"),
    ("Could you send us $50 to claim your prize?", "send us $50"),
])
def test_rules_only_flags_payment_required_to_receive_an_offer(client_and_provider, message, quote):
    client, provider = client_and_provider
    provider.side_effect = RateLimited()
    result = client.post("/check", json={"message": message}).json()

    assert (result["verdict"], result["analysis_source"]) == ("likely_scam", "rules_only")
    assert [item["check"] for item in result["evidence"]].count("advance_fee") == 1
    assert [item["quote"] for item in result["tactics"] if item["name"] == "payment_request"] == [quote]
    assert all(item["quote"] in message for item in result["tactics"])


@pytest.mark.parametrize("message", [
    "Please do not pay a shipping fee to claim your prize.",
    "Pay no fee to collect your prize.",
    "No processing fee is required before we release your loan.",
    "We will pay the transfer fee before we release your inheritance.",
    "Pay the processing fee to submit your loan application.",
    "Your loan has already been paid out. Please pay the late fee on your first instalment.",
    "Read this prize notice. Please pay the registration fee for next month's workshop.",
    "Your loan is ready. Pay the processing fee for next month's workshop.",
    "You won a prize! The club is collecting dues. Pay the membership fee first.",
    "Nobody said you won a prize. Pay the registration fee first.",
    "Read the loan policy at https://help.example/pay-the-fee-to-claim-your-prize.",
    "Pay the processing fee to get your loan application reviewed.",
    "Please pay $50 to get your loan statement.",
    "You won a prize! Pay the registration fee first to enter next month's workshop.",
    "Your loan is ready. Pay the processing fee in advance of next month's workshop.",
    "Should you pay a shipping fee to claim your prize? No.",
    "If we asked you to pay a fee before we release your inheritance, that was a scam.",
    "The contest email states: Pay a fee to claim your prize. Report it as a scam.",
])
def test_rules_only_advance_fee_requires_payment_as_condition_of_the_offer(client_and_provider, message):
    client, provider = client_and_provider
    provider.side_effect = RateLimited()
    result = client.post("/check", json={"message": message}).json()

    assert result["verdict"] != "likely_scam"
    assert "advance_fee" not in {item["check"] for item in result["evidence"]}


def test_reports_offer_fee_once_when_the_model_also_warns(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("suspicious", [{"name": "urgency", "quote": "Final notice"}])
    message = "Final notice. Pay the release fee before we disburse your loan. This is the last step for your investment."

    result = client.post("/check", json={"message": message}).json()

    assert (result["verdict"], result["llm_status"]) == ("likely_scam", "used")
    assert [item["check"] for item in result["evidence"]].count("advance_fee") == 1
    assert [item["quote"] for item in result["tactics"] if item["name"] == "payment_request"] == [
        "Pay the release fee",
    ]


@pytest.mark.parametrize("llm_status", ["used", "rate_limited"])
def test_corroborating_rule_requires_a_model_warning(client_and_provider, llm_status):
    client, provider = client_and_provider
    if llm_status == "used":
        provider.return_value = assessment("likely_safe")
    else:
        provider.side_effect = RateLimited
    message = "You're speaking with the exchange. Send me the login code."

    result = client.post("/check", json={"message": message}).json()
    assert (result["verdict"], result["score"], result["llm_status"]) == ("likely_safe", 0.0, llm_status)
    assert result["evidence"] == []


def test_ordinary_message_is_likely_safe(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": "Dinner is at 6 as usual."}).json()
    assert (result["verdict"], result["score"]) == ("likely_safe", 0.0)
    assert result["tactics"] == result["evidence"] == []
    assert result["next_steps"] and result["aftermath"]


def test_lookalike_rule_overrides_reassuring_model(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": "Go to https://PayPa1.com/pay?reference=private."}).json()
    assert result["score"] == 0.8
    assert result["evidence"] == [{"check": "lookalike_domain", "detail": "PayPa1.com resembles paypal.com."}]
    assert result["tactics"][0]["quote"] == "PayPa1.com"


@pytest.mark.parametrize("host", ["www.PayPa1.com", "login.secure.paypa1.com"])
@pytest.mark.parametrize("model_available", [True, False])
def test_lookalike_subdomains_keep_original_host_quote(client_and_provider, host, model_available):
    client, provider = client_and_provider
    if model_available:
        provider.return_value = assessment("likely_safe")
    else:
        provider.side_effect = httpx.ReadTimeout("timeout")

    result = client.post("/check", json={"message": f"Go to https://{host}/login."}).json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert result["evidence"] == [{"check": "lookalike_domain", "detail": f"{host} resembles paypal.com."}]
    assert result["tactics"][0]["quote"] == host


@pytest.mark.parametrize("host", [
    "www.paypal.com", "paypa1.com.example", "notpaypa1.com", "mijn.postnl.nl", "www.postnl.be", "postnl.com",
])
def test_official_and_unrelated_hosts_do_not_trigger_rule(client_and_provider, host):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": f"See https://{host}/"}).json()
    assert result["verdict"] == "likely_safe"
    assert result["evidence"] == []


def test_overlapping_cues_cannot_corroborate(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", [
        {"name": "payment_request", "quote": "pay right now"},
        {"name": "urgency", "quote": "right now"},
    ])
    result = client.post("/check", json={"message": "Please pay right now."}).json()
    assert result["score"] == 0.50


@pytest.mark.parametrize(("lure", "kind", "route"), [
    ("Alder Bank has frozen your account.", "impersonation", "Call +1 202 555 0143"),
    ("You've won a cash prize.", "reward", "Follow https://claim.example/"),
])
def test_routed_lures_can_corroborate_a_likely_scam(client_and_provider, lure, kind, route):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", [
        {"name": kind, "quote": lure},
        {"name": "channel_switch", "quote": route},
    ])
    result = client.post("/check", json={"message": f"{lure} {route}"}).json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert {item["quote"] for item in result["tactics"]} == {lure, route}


@pytest.mark.parametrize(("tactics", "message"), [
    ([{"name": "urgency", "quote": "Due today"}, {"name": "channel_switch", "quote": "See https://club.example"}],
     "Due today. See https://club.example for training details."),
    ([{"name": "reward", "quote": "Claim your prize"}, {"name": "channel_switch", "quote": "our newsletter"}],
     "Claim your prize from last week's game. See our newsletter for the match results."),
    ([{"name": "reward", "quote": "Call to claim your prize"}, {"name": "channel_switch", "quote": "Call"}],
     "Call to claim your prize."),
])
def test_routing_evidence_still_needs_a_distinct_lure(client_and_provider, tactics, message):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", tactics)
    result = client.post("/check", json={"message": message}).json()
    assert (result["verdict"], result["score"]) == ("suspicious", 0.50)


@pytest.mark.parametrize(("message", "check"), [
    ("Your card was blocked. Call +1 202 555 0143.", "account_lure"),
    ("Account is locked. Verify your account at https://access.example/.", "account_lure"),
    ("To claim your prize, visit https://prize.example/.", "reward_lure"),
    ("Your card was blocked. Use the number on your card.", None),
    ("Welcome. Verify your account at https://member.example/.", None),
    ("Your code is 123456. Do not share it.", None),
    ("Our regular summer sale is now live at https://store.example/.", None),
])
def test_rules_only_verdict_uses_evidence(client_and_provider, message, check):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    result = client.post("/check", json={"message": message}).json()
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", "rate_limited")
    assert result["verdict"] == ("suspicious" if check else "likely_safe")
    assert {item["check"] for item in result["evidence"]} == ({check} if check else set())
    assert all(item["quote"] in message for item in result["tactics"])


@pytest.mark.parametrize(("message", "quote"), [
    ("You've won $1000! Visit https://claim.example/", "You've won $1000"),
    ("You won $1,000.50! Visit https://claim.example/", "You won $1,000.50"),
    ("You won $ https://claim.example/ 9. Claim now.", None),
])
def test_rules_only_reward_quote_keeps_the_full_amount_in_one_span(client_and_provider, message, quote):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    response = client.post("/check", json={"message": message})
    assert response.status_code == 200
    result = response.json()
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", "rate_limited")
    assert result["verdict"] == ("suspicious" if quote else "likely_safe")
    assert [item["check"] for item in result["evidence"]] == (["reward_lure"] if quote else [])
    assert [item["quote"] for item in result["tactics"]] == ([quote] if quote else [])


@pytest.mark.parametrize(("failure", "status"), [
    (httpx.ReadTimeout("private detail"), "timeout"), (ValueError("private detail"), "invalid_response"),
])
def test_provider_failure_falls_back(client_and_provider, failure, status, caplog):
    client, provider = client_and_provider
    provider.side_effect = failure
    result = client.post("/check", json={"message": "About our next appointment"}).json()
    assert (result["verdict"], result["score"]) == ("likely_safe", 0.0)
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", status)
    assert result["aftermath"]
    assert status in caplog.text
    assert "private detail" not in caplog.text
    assert "About our next appointment" not in caplog.text


def test_rate_limit_cools_down_but_rules_still_run(client_and_provider):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    assert client.post("/check", json={"message": "Hello there."}).json()["score"] == 0.0
    result = client.post("/check", json={"message": "https://paypa1.com/"}).json()
    assert result["score"] == 0.80
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", "rate_limited")
    provider.assert_awaited_once()


@pytest.mark.parametrize("payload", [
    {"message": "   "}, {"message": "x" * 8001}, {"message": "hi", "sender": "x" * 257},
    {"message": "hi", "sender": ["PayPa1"]},
])
def test_invalid_input_is_rejected_before_assessment(client_and_provider, payload):
    client, provider = client_and_provider
    response = client.post("/check", json=payload)
    assert response.status_code == 422
    assert set(response.json()) == {"detail"}
    provider.assert_not_awaited()


def test_sender_evidence_is_local_and_does_not_supply_quotes(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    message = "Your monthly statement is ready."
    response = client.post("/check", json={"message": message, "sender": "  PayPa1  "})
    result = response.json()
    assert result["score"] == 0.20
    assert result["tactics"] == []
    assert result["evidence"] == [
        {"check": "sender_pattern", "detail": "The sender name resembles PayPal."},
    ]
    provider.assert_awaited_once_with(message, "en")


@pytest.mark.parametrize("payload", [
    {"message": "Call +1 (900) 555-0123."},
    {"message": "Your monthly statement is ready.", "sender": "+19005550123"},
    {"message": "Call +1-900-555-0123.", "sender": "+19005550123"},
])
def test_premium_phone_evidence_omits_full_number(client_and_provider, payload):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    response = client.post("/check", json={**payload, "reply_language": "en"})
    assert response.status_code == 200
    result = response.json()
    assert result["evidence"] == [
        {"check": "phone_pattern", "detail": "A +1 900 number can charge extra for calls."},
    ]
    assert result["tactics"] == []
    assert result["score"] == 0.20


@pytest.mark.parametrize("payload", [
    {"message": "Your statement is ready."},
    {"message": "Your statement is ready.", "sender": None},
    {"message": "Your statement is ready.", "sender": " "},
    {"message": "Call +1 800 555 0123.", "sender": "PayPal"},
    {"message": "Call 900-555-0123.", "sender": "PayPa1 Support"},
    {"message": "Call +1 900 555 012.", "sender": "+1 (900 555-0123"},
    {"message": "Call +1 900 555 01234.", "sender": "+1 900 555 0123 456"},
    {"message": "See https://example.com/+19005550123."},
])
def test_normal_and_malformed_contacts_supply_no_pattern_evidence(client_and_provider, payload):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    response = client.post("/check", json=payload)
    assert response.status_code == 200
    assert response.json()["evidence"] == []


def test_rule_parsing_does_not_cache_submitted_urls():
    cache_before = urlsplit.cache_info()
    message = "https://account:example@ordinary.example/path?private=example#fragment"
    assert url_findings(message) == []
    assert urlsplit.cache_info() == cache_before


@pytest.mark.parametrize(("message", "verdict", "expected_checks"), [
    ("Pay the fee within 24 hours at https://postnl-redelivery.example/pay", "likely_scam",
     {"payment_request", "urgency", "brand_impersonation"}),
    ("Pay the fee within 24 hours at https://track.postnl.nl", "suspicious", {"payment_request", "urgency"}),
    ("See https://one.xyz, https://two.top and https://three.icu", "suspicious", {"suspicious_tld"}),
    ("See https://postnl.nl.example", "suspicious", {"brand_impersonation"}),
    ("See https://example.org/postnl-redelivery.top/act-now?pay=fee", "likely_safe", set()),
    ("No fee is required. We already paid the last invoice.", "likely_safe", set()),
])
def test_rules_count_distinct_signals_and_check_the_actual_host(
    client_and_provider, message, verdict, expected_checks,
):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": message}).json()
    assert result["verdict"] == verdict
    assert {item["check"] for item in result["evidence"]} == expected_checks
    assert all(item["quote"] in message for item in result["tactics"])


def test_spanish_result_localizes_model_and_rule_evidence(client_and_provider):
    client, provider = client_and_provider
    message = "Tu cuenta está bloqueada. Comparte tu código en https://PayPa1.com/Inicio."
    provider.return_value = assessment("suspicious", [
        {"name": "sensitive_information_request", "quote": "Comparte tu código"},
    ], "bank")

    result = client.post("/check", json={"message": message}).json()

    assert (result["language"], result["verdict"], result["score"]) == ("es", "likely_scam", 0.80)
    assert result["labels"]["Likely a scam"] == "Probable estafa"
    assert result["tactics"][0] == {
        "name": "sensitive_information_request", "quote": "Comparte tu código",
        "why": "El mensaje pide información privada.",
    }
    assert result["evidence"][0]["detail"] == "PayPa1.com se parece a paypal.com."
    assert result["next_steps"][0].startswith("No te apresures")
    assert result["aftermath"][0].startswith("Si compartiste datos bancarios")
    provider.assert_awaited_once_with(message, "es")


def test_reply_language_override_leaves_risk_and_quotes_intact(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    message = "Pay the invoice immediately."
    english = client.post("/check", json={"message": message}).json()
    french = client.post("/check", json={"message": f"{message} Please reply in French."}).json()
    german = client.post("/check", json={"message": message, "reply_language": "de-DE"}).json()

    assert [english["language"], french["language"], german["language"]] == ["en", "fr", "de"]
    assert french["labels"]["Suspicious"] == "Suspect"
    assert german["labels"]["Suspicious"] == "Verdächtig"
    for result in (french, german):
        assert (result["score"], result["verdict"]) == (english["score"], english["verdict"])
        assert [item["quote"] for item in result["tactics"]] == [item["quote"] for item in english["tactics"]]
        assert result["next_steps"] != english["next_steps"]
    assert provider.await_args_list == [call(message, code) for code in ("en", "fr", "de")]


def test_mixed_language_uses_request_and_unclear_input_uses_conversation(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    message = "¿Puedes revisar este mensaje?: YOUR ACCOUNT IS LOCKED. VERIFY IMMEDIATELY."
    mixed = client.post("/check", json={"message": message, "conversation_language": "fr"}).json()
    unclear = client.post("/check", json={"message": "1234", "conversation_language": "fr"}).json()
    default = client.post("/check", json={"message": "1234"}).json()

    assert mixed["language"] == "es"
    assert mixed["tactics"][0]["quote"] == "IMMEDIATELY"
    assert unclear["language"] == "fr"
    assert default["language"] == "en"


def test_equivalent_multilingual_payment_rules_have_equal_risk(client_and_provider):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    results = [client.post("/check", json={"message": message}).json() for message in (
        "Pay the invoice immediately.",
        "Paga la factura de inmediato.",
        "Payez la facture immédiatement.",
        "Zahlen Sie die Rechnung sofort.",
        "Pague a fatura imediatamente.",
        "कृपया तुरंत बिल का भुगतान करें।",
    )]

    assert [result["language"] for result in results] == ["en", "es", "fr", "de", "pt", "hi"]
    assert {(result["verdict"], result["score"]) for result in results} == {("suspicious", 0.40)}
    assert all(result["analysis_source"] == "rules_only" for result in results)


def test_hindi_result_keeps_exact_quotes_and_domain_spelling(client_and_provider):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    message = "कृपया तुरंत शुल्क का भुगतान करें। https://PayPa1.com/fees"

    response = client.post("/check", json={"message": message})

    assert response.status_code == 200
    result = response.json()
    assert (result["language"], result["verdict"], result["score"]) == ("hi", "likely_scam", 0.80)
    assert result["labels"]["Likely a scam"] == "संभावित धोखाधड़ी"
    assert result["evidence"][0]["detail"] == "PayPa1.com का नाम paypal.com जैसा दिखता है।"
    assert [tactic["quote"] for tactic in result["tactics"]] == ["तुरंत", "शुल्क का भुगतान करें", "PayPa1.com"]
    assert result["next_steps"][0].startswith("जवाब देने")
    assert result["aftermath"][0].startswith("अगर आपने")


@pytest.mark.parametrize("message", [
    "Please reply in Hindi: Pay the invoice immediately.",
    "हिंदी में जवाब दें: Pay the invoice immediately.",
    "Pay the invoice immediately. Hindi mein jawab dein.",
    "क्या यह धोखा है? Pay the invoice immediately.",
])
def test_explicit_and_mixed_hindi_requests(client_and_provider, message):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": message, "conversation_language": "en"}).json()

    assert (result["language"], result["verdict"], result["score"]) == ("hi", "suspicious", 0.40)
    assert [tactic["quote"] for tactic in result["tactics"]] == ["Pay the invoice", "immediately"]


def test_hindi_routing_tactic_uses_existing_corroboration(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", [
        {"name": "reward", "quote": "आपने इनाम जीता है"},
        {"name": "channel_switch", "quote": "यहाँ क्लिक करें"},
    ])
    result = client.post("/check", json={"message": "आपने इनाम जीता है। यहाँ क्लिक करें।"}).json()

    assert (result["language"], result["verdict"], result["score"]) == ("hi", "likely_scam", 0.80)
    assert result["tactics"][1]["quote"] == "यहाँ क्लिक करें"


def test_devanagari_digits_use_conversation_language(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": "१२३४५६७८", "conversation_language": "fr"}).json()

    assert result["language"] == "fr"
