import os
import re
from base64 import b64decode
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

WEB = Path(__file__).resolve().parents[1] / "web"
ASSETS = {
    "/": "index.html",
    "/static/style.css": "style.css",
    "/static/check.js": "check.js",
}
URL = "http://second-look.test/"
BOT = "https://t.me/Secondlook_scamcheck_bot"
PNG = b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0uUAAAAASUVORK5CYII=")
IMAGE = {"name": "screenshot.png", "mimeType": "image/png", "buffer": PNG}


@pytest.fixture(scope="module")
def web_browser():
    # Optional test-only tooling. The site and default CI use no browser libraries.
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=os.getenv("SECOND_LOOK_BROWSER_CHANNEL"))
        yield SimpleNamespace(browser=browser, expect=api.expect)
        browser.close()


@pytest.fixture
def open_page(web_browser):
    pages = []

    def open(**options):
        page = web_browser.browser.new_page(**options)
        pages.append(page)

        def serve(route):
            url = urlsplit(route.request.url)
            asset = ASSETS.get(url.path)
            if url.netloc == "second-look.test" and asset:
                route.fulfill(path=WEB / asset)
            else:
                route.abort()

        page.route("**/*", serve)
        page.goto(URL)
        return page, web_browser.expect

    yield open
    for page in pages:
        page.close()


def result(verdict, *, score=0.8, tactics=(), evidence=()):
    return {
        "verdict": verdict,
        "score": score,
        "analysis_source": "llm",
        "llm_status": "used",
        "tactics": list(tactics),
        "evidence": list(evidence),
        "next_steps": ["Check with a contact you trust."],
        "aftermath": ["If you sent money, call your bank."],
    }


def test_report_copy_and_opt_in_feedback_in_browser(open_page):
    page, expect = open_page(viewport={"width": 390, "height": 844})
    text = "Pay right now. The private reference number is 12345."
    report = {
        "title": "Report this scam", "text": "I received a message that may be a scam.\n• “Pay right now”",
        "places": "Where to report in India",
        "bank": "Call your bank using the number on your card or in its official app.",
        "upi": "Report fraud in your UPI app.",
        "links": [
            {"label": "cybercrime.gov.in", "url": "https://www.cybercrime.gov.in/",
             "instruction": "If you lost money or shared card, UPI or bank details, call 1930 immediately or report at"},
            {"label": "sancharsaathi.gov.in/sfc", "url": "https://sancharsaathi.gov.in/sfc",
             "instruction": "Report suspicious calls, SMS or WhatsApp messages within 30 days through Chakshu at"},
        ],
    }
    data = {**result("suspicious"), "report": report}
    page.route("**/check", lambda route: route.fulfill(json=data))
    votes = []

    def feedback(route):
        votes.append(route.request.post_data_json)
        route.fulfill(json={"shared": votes[-1]["share"]})

    page.route("**/feedback", feedback)
    page.evaluate("""Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async value => { window.copiedReport = value; } }
    })""")
    page.get_by_label("Paste the message").fill(text)
    check = page.get_by_role("button", name="Check message")
    check.click()
    page.get_by_text("Report this scam", exact=True).click()
    for link in report["links"]:
        expect(page.locator("#report-links").get_by_role("link", name=link["label"])).to_have_attribute("href", link["url"])
    expect(page.locator("#report-links")).to_contain_text("call 1930 immediately")
    expect(page.locator("#report-links")).to_contain_text("Report suspicious calls, SMS or WhatsApp messages")
    expect(page.locator("#report-links")).to_contain_text("official app")
    expect(page.locator("#report-links")).to_contain_text("Report fraud in your UPI app.")
    page.get_by_role("button", name="Copy report").click()
    expect(page.locator("#report-status")).to_have_text("Report copied.")
    assert page.evaluate("window.copiedReport") == report["text"]

    consent = page.get_by_role("checkbox", name="Share this message anonymously to improve the checker?")
    expect(consent).not_to_be_checked()
    page.get_by_role("button", name="👍 Right").click()
    expect(page.locator("#feedback-status")).to_have_text("Thanks for your feedback.")
    assert votes[0]["vote"] == "right" and "message" not in votes[0]

    check.click()
    consent.check()
    page.get_by_role("button", name="👎 Wrong").click()
    expect(page.locator("#feedback-status")).to_have_text("Thanks. Your message was shared without phone numbers or emails.")
    assert votes[1]["message"] == text and votes[1]["share"] is True
    assert votes[0]["submission"] != votes[1]["submission"]

    data.update(verdict="likely_safe", report=None)
    check.click()
    expect(page.locator("#report")).to_be_hidden()
    expect(consent).not_to_be_checked()


def test_keyboard_check_announces_wait_and_renders_exact_phrases(open_page):
    page, expect = open_page(viewport={"width": 390, "height": 844}, color_scheme="light")
    checks = []
    page.route("**/check", lambda route: checks.append(route))
    message = "<img src=x> Pay right now. Pay right now. Pay RIGHT NOW."
    page.keyboard.press("Tab")
    expect(page.get_by_role("button", name="Dark mode")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="1930", exact=True)).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="cybercrime.gov.in", exact=True)).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="See test results", exact=True)).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_role("tab", name="Paste text")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_label("Paste the message")).to_be_focused()
    page.keyboard.insert_text(message)
    page.keyboard.press("Tab")
    expect(page.get_by_role("button", name="Parcel scam")).to_be_focused()
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    expect(page.get_by_text("Add sender (optional)")).to_be_focused()
    page.keyboard.press("Space")
    page.keyboard.press("Tab")
    expect(page.get_by_label("Sender")).to_be_focused()
    page.keyboard.insert_text("Unknown")
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="Privacy")).to_be_focused()
    page.keyboard.press("Tab")
    button = page.get_by_role("button", name="Check message")
    expect(button).to_be_focused()
    page.keyboard.press("Enter")
    pending = page.get_by_role("button", name="Checking…")
    expect(pending).to_be_disabled()
    expect(pending).to_be_focused()
    expect(page.locator("#checking-status")).to_contain_text("a minute to wake up")
    page.keyboard.press("Enter")
    page.locator("#message").fill("A different draft")
    assert len(checks) == 1
    assert checks[0].request.post_data_json == {"message": message, "sender": "Unknown"}
    checks[0].fulfill(json=result(
        "likely_scam",
        tactics=[
            {"name": "payment_request", "quote": "Pay right now", "why": "It asks for money."},
            {"name": "urgency", "quote": "right now", "why": "It uses <b>pressure</b>."},
            {"name": "urgency", "quote": "right NOW", "why": "This was never in the message."},
        ],
        evidence=[{"detail": "It asks for money."}, {"detail": "The sender is unfamiliar."}],
    ))

    expect(page.get_by_role("heading", name="Likely a scam")).to_be_focused()
    expect(page.locator("#verdict-icon")).to_have_text("×")
    expect(page.locator("#checking-status")).to_be_empty()
    expect(button).to_be_enabled()
    assert page.locator("#preview").evaluate("""element => {
        const original = element.cloneNode(true);
        original.querySelectorAll(".inline-clue").forEach(tag => tag.remove());
        return original.textContent;
    }""") == message
    expect(page.locator("#preview img, #clues b")).to_have_count(0)
    expect(page.locator("#preview mark")).to_have_text(["Pay right now", "Pay right now"])
    expect(page.locator("#preview .inline-clue")).to_have_text(["Payment · Pressure", "Payment · Pressure"])
    expect(page.get_by_role("meter", name="Scam risk score")).to_have_attribute("aria-valuenow", "80")
    expect(page.locator(".clue-tag")).to_have_text(["Asks for money", "Pressure to act quickly"])
    expect(page.locator("#clues li")).to_have_count(3)
    expect(page.locator("#clues li").nth(2)).to_have_text("The sender is unfamiliar.")
    expect(page.locator("#next-steps li")).to_have_count(1)
    expect(page.locator("#aftermath li")).to_be_visible()
    page.keyboard.press("Tab")
    expect(page.get_by_text("What to do", exact=True)).to_be_focused()
    page.keyboard.press("Space")
    expect(page.locator("#next-steps li")).to_be_hidden()
    page.keyboard.press("Tab")
    expect(page.get_by_text("I already clicked or paid")).to_be_focused()
    page.keyboard.press("Space")
    expect(page.locator("#aftermath li")).to_be_hidden()
    assert page.evaluate("Object.keys(localStorage)") == []


@pytest.mark.parametrize(
    ("verdict", "label", "icon", "recovery_open"),
    [("likely_safe", "Likely safe", "✓", False), ("suspicious", "Suspicious", "!", True)],
)
def test_verdict_without_clues(open_page, verdict, label, icon, recovery_open):
    page, expect = open_page(viewport={"width": 320, "height": 700}, color_scheme="dark")
    data = result(verdict)
    data.update(analysis_source="rules_only", llm_status="rate_limited")
    page.route("**/check", lambda route: route.fulfill(json=data))
    page.get_by_label("Paste the message").fill("https://example.test/" + "a" * 250)
    page.get_by_role("button", name="Check message").click()
    expect(page.get_by_role("heading", name=label)).to_be_visible()
    expect(page.locator("#verdict-icon")).to_have_text(icon)
    expect(page.locator("#analysis-source")).to_contain_text("Checked with rules only")
    expect(page.locator("#explanations")).to_be_hidden()
    assert page.locator("#uncertain").is_visible() == (verdict == "suspicious")
    assert page.locator("#recovery").evaluate("panel => panel.open") == recovery_open
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")


@pytest.mark.parametrize(
    ("message", "sender", "field", "warning"),
    [
        ("  ", "", "message", "Paste a message to check."),
        ("😀" * 8001, "", "message", "Shorten the message to 8,000 characters or fewer."),
        ("Message", "x" * 257, "sender", "Shorten the sender to 256 characters or fewer."),
    ],
    ids=["blank-message", "long-message", "long-sender"],
)
def test_invalid_input_points_to_the_field(open_page, message, sender, field, warning):
    page, expect = open_page()
    checks = []
    page.route("**/check", lambda route: checks.append(route))
    page.locator("#message").fill(message)
    if sender:
        page.get_by_text("Add sender (optional)").click()
        page.locator("#sender").fill(sender)
    page.get_by_role("button", name="Check message").click()
    expect(page.locator("#" + field)).to_be_focused()
    expect(page.locator("#" + field)).to_have_attribute("aria-invalid", "true")
    expect(page.locator("#" + field + "-error")).to_have_text(warning)
    assert not checks
    page.locator("#" + field).fill("Fixed")
    expect(page.locator("#" + field + "-error")).to_be_empty()


def test_failure_keeps_message_and_allows_retry(open_page):
    page, expect = open_page()
    message = "Dinner is at six."
    page.get_by_label("Paste the message").fill(message)
    button = page.get_by_role("button", name="Check message")
    page.route("**/check", lambda route: route.fulfill(status=503), times=1)
    button.click()
    expect(page.locator("#status")).to_contain_text("Please try again.")
    expect(page.locator("#result")).to_be_hidden()
    expect(page.get_by_label("Paste the message")).to_have_value(message)
    expect(button).to_be_enabled()

    page.route("**/check", lambda route: route.fulfill(json=result("likely_safe")))
    button.click()
    expect(page.get_by_role("heading", name="Likely safe")).to_be_focused()


def test_theme_follows_system_until_overridden(open_page):
    page, expect = open_page(color_scheme="light")
    root = page.locator("html")
    expect(root).to_have_attribute("data-theme", "light")
    expect(page.locator("#moon-icon")).to_be_visible()
    page.emulate_media(color_scheme="dark")
    expect(root).to_have_attribute("data-theme", "dark")
    expect(page.locator("#sun-icon")).to_be_visible()
    page.get_by_role("button", name="Light mode").press("Space")
    expect(root).to_have_attribute("data-theme", "light")
    page.reload()
    expect(root).to_have_attribute("data-theme", "light")
    expect(page.get_by_role("link", name="Open the Second Look Telegram bot")).to_have_attribute("href", BOT)
    page.get_by_role("link", name="Privacy").press("Enter")
    expect(page.get_by_role("heading", name="Privacy")).to_be_focused()


def luminance(color):
    channels = [int(color[start:start + 2], 16) / 255 for start in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_contrast_and_text_resize(open_page, theme):
    page, expect = open_page(viewport={"width": 640, "height": 800}, color_scheme=theme)
    expect(page.locator("body")).to_have_css("font-size", "18px")
    colors = page.locator("html").evaluate("""root => Object.fromEntries(
        Array.from(getComputedStyle(root)).filter(key => key.startsWith('--'))
            .map(key => [key.slice(2), getComputedStyle(root).getPropertyValue(key).trim()])
    )""")
    text_pairs = [
        ("text", "page"), ("text", "surface"), ("text", "field"), ("text", "guide"), ("text", "inset"),
        ("heading", "page"), ("heading", "guide"), ("heading", "surface"),
        ("muted", "page"), ("muted", "surface"), ("muted", "field"), ("muted", "inset"),
        ("link", "page"), ("link", "surface"), ("link", "guide"), ("link", "inset"),
        ("action-text", "action"), ("action-text", "action-hover"), ("text", "mark"),
        ("scam-text", "scam-bg"), ("scam-text", "surface"),
        ("suspicious-text", "suspicious-bg"), ("safe-text", "safe-bg"),
    ]
    control_pairs = [
        ("control", "page"), ("control", "field"), ("control", "inset"), ("control", "surface"),
        ("focus", "page"), ("focus", "surface"), ("focus", "inset"), ("focus", "guide"),
        ("focus", "scam-bg"), ("focus", "suspicious-bg"), ("focus", "safe-bg"),
    ]
    for pairs, minimum in [(text_pairs, 4.5), (control_pairs, 3.0)]:
        for foreground, background in pairs:
            low, high = sorted((luminance(colors[foreground]), luminance(colors[background])))
            ratio = (high + 0.05) / (low + 0.05)
            assert ratio >= minimum, (theme, foreground, background, ratio)

    page.locator("html").evaluate("root => root.style.fontSize = '225%'")
    expect(page.locator("body")).to_have_css("font-size", "36px")
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")


def test_screenshot_upload_uses_extracted_text_in_redesigned_result(open_page):
    page, expect = open_page(viewport={"width": 320, "height": 700})
    message = "Pay right now."
    data = result("likely_scam", tactics=[
        {"name": "urgency", "quote": "right now", "why": "It pressures you to act quickly."},
    ])
    data["message"] = message
    page.route("**/check/screenshot", lambda route: route.fulfill(json=data))
    page.get_by_role("tab", name="Paste text").press("ArrowRight")
    expect(page.get_by_role("tab", name="Screenshot")).to_be_focused()
    expect(page.get_by_role("tab", name="Screenshot")).to_have_attribute("aria-selected", "true")
    expect(page.get_by_role("tabpanel", name="Paste text", include_hidden=True)).to_be_hidden()
    page.keyboard.press("Tab")
    choose = page.get_by_role("button", name="Choose a screenshot")
    expect(choose).to_be_focused()
    with page.expect_file_chooser() as picker:
        choose.press("Enter")
    picker.value.set_files(IMAGE)
    expect(page.get_by_role("img", name="Selected screenshot preview")).to_be_visible()
    expect(page.locator("#screenshot-name")).to_have_text("screenshot.png")
    with page.expect_request("**/check/screenshot") as upload:
        page.get_by_role("button", name="Check message").click()
    assert upload.value.post_data_buffer == PNG
    expect(page.get_by_role("heading", name="Likely a scam")).to_be_focused()
    assert page.locator("#preview").evaluate("""element => {
        const original = element.cloneNode(true);
        original.querySelectorAll(".inline-clue").forEach(tag => tag.remove());
        return original.textContent;
    }""") == message
    expect(page.locator("#preview-heading")).to_have_text("Text from your screenshot")
    expect(page.locator("#preview mark")).to_have_text("right now")
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")


def test_screenshot_drop_rejects_bad_files_and_keeps_tabs_independent(open_page):
    page, expect = open_page(reduced_motion="reduce")
    page.get_by_label("Paste the message").fill("My text draft")
    page.get_by_role("tab", name="Paste text").press("End")

    def drop(*files):
        page.locator("#drop-zone").evaluate("""(zone, files) => {
            const dataTransfer = new DataTransfer();
            for (const {name, bytes, type} of files) {
                dataTransfer.items.add(new File([new Uint8Array(bytes)], name, {type}));
            }
            zone.dispatchEvent(new DragEvent("dragover", {dataTransfer, cancelable: true, bubbles: true}));
            zone.dispatchEvent(new DragEvent("drop", {dataTransfer, cancelable: true, bubbles: true}));
        }""", files)

    invalid = {"name": "wrong.txt", "bytes": [1], "type": "text/plain"}
    drop(invalid)
    expect(page.locator("#screenshot-error")).to_contain_text("PNG, JPEG, or WebP")
    drop(invalid, invalid)
    expect(page.locator("#screenshot-error")).to_have_text("Choose one screenshot at a time.")
    page.locator("#screenshot").set_input_files({**IMAGE, "buffer": b"x" * (2 * 1024 * 1024 + 1)})
    expect(page.locator("#screenshot-error")).to_have_text("Choose an image up to 2 MB.")
    page.locator("#screenshot").set_input_files({**IMAGE, "buffer": b"corrupted image"})
    expect(page.locator("#screenshot-error")).to_contain_text("couldn’t open this image")
    drop({"name": "dragged.png", "bytes": list(PNG), "type": "image/png"})
    expect(page.locator("#screenshot-name")).to_have_text("dragged.png")
    expect(page.locator("#screenshot-error")).to_be_empty()
    page.get_by_role("button", name="Remove screenshot").click()
    expect(page.get_by_role("button", name="Choose a screenshot")).to_be_focused()
    expect(page.locator("#screenshot-preview")).to_be_hidden()
    page.get_by_role("button", name="Check message").click()
    expect(page.locator("#screenshot-error")).to_have_text("Choose a screenshot to check.")

    drop({"name": "dragged.png", "bytes": list(PNG), "type": "image/png"})
    page.get_by_role("tab", name="Screenshot").press("Home")
    expect(page.get_by_label("Paste the message")).to_have_value("My text draft")
    page.route("**/check", lambda route: route.fulfill(json=result("likely_safe", score=0)))
    with page.expect_request("**/check") as request:
        page.get_by_role("button", name="Check message").click()
    assert request.value.post_data_json == {"message": "My text draft", "sender": ""}
    expect(page.get_by_role("heading", name="Likely safe")).to_be_visible()


def test_share_contains_only_the_summary_and_handles_blocked_clipboard(open_page):
    page, expect = open_page(reduced_motion="reduce")
    page.evaluate("""() => Object.defineProperty(navigator, "clipboard", {value: {
        writeText: async text => {
            if (window.denyCopy) throw new Error("Permission denied");
            window.copiedSummary = text;
        }
    }})""")
    private = "Private message at https://unknown.example"
    page.get_by_label("Paste the message").fill(private)
    page.route("**/check", lambda route: route.fulfill(json=result("suspicious", score=0.5)))
    page.get_by_role("button", name="Check message").click()
    copy = page.get_by_role("button", name="Copy to share")
    copy.click()
    expect(page.locator("#copy-status")).to_contain_text("Summary copied")
    summary = page.evaluate("window.copiedSummary")
    assert summary == (
        "Second Look result: Suspicious\nScam risk score: 50/100\n\n"
        "What to do\n1. Check with a contact you trust."
    )
    assert private not in summary

    page.evaluate("window.denyCopy = true")
    copy.click()
    fallback = page.get_by_label("Select and copy this summary")
    expect(fallback).to_have_value(summary)
    expect(fallback).to_be_focused()


@pytest.mark.parametrize("motion", ["no-preference", "reduce"])
def test_example_checking_and_result_motion(open_page, motion):
    page, expect = open_page(viewport={"width": 390, "height": 700}, reduced_motion=motion)
    for name, prefix in [("Parcel scam", "India Post"), ("UPI scam", "PhonePe"), ("Bank alert", "SBI")]:
        page.get_by_role("button", name=name).click()
        expect(page.get_by_label("Paste the message")).to_have_value(re.compile("^" + prefix))
        expect(page.locator("#example-status")).to_contain_text("example added")

    page.clock.install()
    checks = []
    page.route("**/check", lambda route: checks.append(route))
    page.get_by_role("button", name="Check message").click()
    expect(page.locator("#checking-tip")).to_contain_text("sleeping server")
    page.clock.fast_forward(5100)
    tip = "sleeping server" if motion == "reduce" else "looking for warning signs"
    expect(page.locator("#checking-tip")).to_contain_text(tip)
    checks[0].fulfill(json=result("likely_safe", score=0))
    expect(page.locator("#checking-panel")).to_be_hidden()
    expect(page.locator("#result")).to_have_css("animation-name", "none" if motion == "reduce" else "slide-in")
    expect(page.locator("#score-fill")).to_have_css("animation-name", "none" if motion == "reduce" else "fill-meter")
    process = page.locator(".process")
    process.scroll_into_view_if_needed()
    if motion == "reduce":
        expect(process).to_have_css("animation-name", "none")
    else:
        expect(process).to_have_class("process reveal-on-scroll reveal-active")


def test_link_results_appear_as_plain_text_in_result_card(open_page):
    page, expect = open_page()
    data = result("suspicious", evidence=[
        {"check": "link_destination", "detail": "Short link from bit.ly goes to postnl-pay.top."},
        {"check": "domain_age", "detail": "postnl-pay.top was registered 3 days ago."},
        {"check": "safe_browsing_clear", "detail": "Google Safe Browsing found no known threats for the checked links."},
    ])
    page.route("**/check", lambda route: route.fulfill(json=data))
    page.get_by_label("Paste the message").fill("See https://bit.ly/parcel")
    page.get_by_role("button", name="Check message").click()
    expect(page.get_by_role("heading", name="Link checks")).to_be_visible()
    expect(page.locator("#link-details li")).to_have_text([item["detail"] for item in data["evidence"]])
    expect(page.locator("#link-details a")).to_have_count(0)


def test_web_result_card_switches_language_and_sends_context(open_page, monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from app import api
    from app.detector.llm import Assessor

    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    monkeypatch.setenv("GUARDIAN_DB_PATH", str(tmp_path / "guardians.sqlite3"))
    page, expect = open_page()
    received = []

    with TestClient(api.app) as client:
        def check(route):
            received.append(route.request.post_data_json)
            route.fulfill(json=client.post("/check", json=received[-1]).json())

        page.route("**/check", check)
        page.locator("#message").fill("Revisa este mensaje: Paga la factura de inmediato.")
        page.get_by_role("button", name="Check message").click()
        expect(page.locator("#result")).to_have_attribute("lang", "es")
        expect(page.locator("#verdict")).to_have_text("Sospechoso")
        expect(page.locator("#clues")).to_contain_text("Paga la factura")
        expect(page.locator("#clues")).to_contain_text("Estas palabras te piden que envíes dinero.")
        expect(page.locator("#next-steps")).to_contain_text("Comprueba lo que dice el mensaje")

        page.locator("#message").fill("Please reply in French: Pay the invoice immediately.")
        page.get_by_role("button", name="Check message").click()
        expect(page.locator("#result")).to_have_attribute("lang", "fr")
        expect(page.locator("#verdict")).to_have_text("Suspect")
        expect(page.locator("#next-steps")).to_contain_text("Vérifiez ce que dit le message")
        assert received[-1]["conversation_language"] == "es"

        page.locator("#message").fill("क्या यह धोखा है? Pay the invoice immediately.")
        page.get_by_role("button", name="Check message").click()
        expect(page.locator("#result")).to_have_attribute("lang", "hi")
        expect(page.locator("#verdict")).to_have_text("संदिग्ध")
        expect(page.locator("#clues")).to_contain_text("Pay the invoice")
        expect(page.locator("#next-steps")).to_contain_text("जवाब देने, लिंक खोलने")
        assert received[-1]["conversation_language"] == "fr"

        page.locator("#message").fill("உங்கள் பார்சல் இன்றே வரும்.")
        page.get_by_role("button", name="Check message").click()
        expect(page.locator("#result")).to_have_attribute("lang", "ta")
        expect(page.locator("#verdict")).to_have_text("பாதுகாப்பானதாகத் தெரிகிறது")

        page.locator("#message").fill("Kya yeh message asli hai?")
        page.get_by_role("button", name="Check message").click()
        expect(page.locator("#result")).to_have_attribute("lang", "hi-Latn")
        expect(page.locator("#verdict")).to_have_text("Safe lagta hai")
        assert received[-1]["conversation_language"] == "ta"
