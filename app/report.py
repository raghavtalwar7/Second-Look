from unicodedata import category

from pydantic import BaseModel

from app.detector.contract import CheckResponse
from app.detector.language import LINK_OR_EMAIL, translate
from app.detector.rules import URL
from app.feedback import EMAIL, PHONE

REPORT_TITLE = "Report this scam"
REPORT_COPY = "Copy report"
REPORT_COPIED = "Report copied."
REPORT_SELECT = "Select and copy the report text."
REPORT_PLACES = "Where to report in India"
REPORT_INTRO = "I received a message that may be a scam."
REPORT_FLAGS = "Warning signs in the message"
REPORT_BANK = "Call your bank using the number on your card or in its official app."
REPORT_UPI = "Report fraud in your UPI app."
REPORT_CYBERCRIME = "If you lost money or shared card, UPI or bank details, call 1930 immediately or report at"
REPORT_CHAKSHU = "Report suspicious calls, SMS or WhatsApp messages within 30 days through Chakshu at"


class ReportLink(BaseModel):
    label: str
    url: str
    instruction: str


class ScamReport(BaseModel):
    title: str
    text: str
    places: str
    links: list[ReportLink]
    bank: str
    upi: str


def scam_report(result: CheckResponse, message: str) -> ScamReport | None:
    if result.verdict == "likely_safe":
        return None
    language = result.language
    # Allow short plain-text excerpts only. Leave out links, numbers and contact details.
    text_without_contacts = message
    for pattern in (URL, EMAIL, LINK_OR_EMAIL, PHONE):
        text_without_contacts = pattern.sub("\x00", text_without_contacts)
    quotes: list[str] = []
    budget = min(72, len(" ".join(message.split())) // 2)
    for tactic in result.tactics:
        quote = tactic.quote.strip()
        if (
            3 <= len(quote) <= min(48, budget)
            and quote in text_without_contacts
            and all(char in " ’'-" or category(char)[0] in "LM" for char in quote)
            and not any(quote.casefold() in previous.casefold() or previous.casefold() in quote.casefold()
                        for previous in quotes)
        ):
            quotes.append(quote)
            budget -= len(quote)
            if len(quotes) == 2:
                break
    text = translate(language, REPORT_INTRO)
    if quotes:
        text += "\n" + translate(language, REPORT_FLAGS) + "\n" + "\n".join(f"• “{quote}”" for quote in quotes)
    return ScamReport(
        title=translate(language, REPORT_TITLE), text=text, places=translate(language, REPORT_PLACES),
        links=[
            ReportLink(label="cybercrime.gov.in", url="https://www.cybercrime.gov.in/",
                       instruction=translate(language, REPORT_CYBERCRIME)),
            ReportLink(label="sancharsaathi.gov.in/sfc", url="https://sancharsaathi.gov.in/sfc",
                       instruction=translate(language, REPORT_CHAKSHU)),
        ],
        bank=translate(language, REPORT_BANK), upi=translate(language, REPORT_UPI),
    )
