import os
import sys
from datetime import datetime
from fpdf import FPDF

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.colors import Colors

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports")

RATING_COLORS = {
    "SAFE":             (0,   180, 0),
    "LOW RISK":         (255, 180, 0),
    "MEDIUM RISK":      (255, 120, 0),
    "HIGH RISK":        (220, 30,  30),
}

CHECK_LABELS = {
    "Patterns":   "Pattern Analysis",
    "Domain Age": "Domain Age Check",
    "SSL":        "SSL Certificate Check",
    "VirusTotal": "VirusTotal Scan",
    "Redirects":  "Redirect Chain Check",
}

RECOMMENDATIONS = {
    "SAFE": [
        "This URL passed all security checks and appears safe to visit.",
        "No immediate action required.",
        "Always stay alert - no tool guarantees 100% safety.",
    ],
    "LOW RISK": [
        "This URL shows minor suspicious signals.",
        "Exercise caution before visiting or sharing.",
        "Verify the site owner and check the domain registration.",
    ],
    "MEDIUM RISK": [
        "This URL has multiple suspicious indicators.",
        "We recommend avoiding this URL.",
        "Do not enter personal information or credentials on this site.",
        "Report the URL to your IT or security team if encountered at work.",
    ],
    "HIGH RISK": [
        "DO NOT visit this URL.",
        "Strong indicators of phishing, malware, or malicious intent detected.",
        "If you have already visited, run a full antivirus scan immediately.",
        "Report the URL to Google Safe Browsing: safebrowsing.google.com",
        "Alert others who may have received this link.",
    ],
}


def _sanitize(text):
    """Replace Unicode characters that latin-1 cannot encode."""
    return (text
            .replace("\u2014", "-")
            .replace("\u2013", "-")
            .replace("\u2019", "'")
            .replace("\u2018", "'")
            .replace("\u201c", '"')
            .replace("\u201d", '"')
            .encode("latin-1", "replace")
            .decode("latin-1"))


def _get_rating_key(rating):
    """Normalize any rating string to a key that exists in RATING_COLORS."""
    for key in RATING_COLORS:
        if rating.upper().startswith(key):
            return key
    return "SAFE"


class _PDF(FPDF):

    def header(self):
        # Dark navy background bar
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 32, "F")

        # Vibranium title
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(100, 200, 255)
        self.set_xy(0, 5)
        self.cell(210, 10, "VIBRANIUM", align="C")

        # Subtitle
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(255, 255, 255)
        self.set_xy(0, 16)
        self.cell(210, 6, "URL THREAT INTELLIGENCE REPORT", align="C")

        # Byline
        self.set_font("Helvetica", "", 8)
        self.set_text_color(160, 200, 255)
        self.set_xy(0, 23)
        self.cell(210, 5, "By Yousaf Rahil  |  Vibranium URL Scanner v1.0  |  Educational Use Only", align="C")

        self.ln(16)

    def footer(self):
        self.set_y(-16)
        self.set_draw_color(180, 180, 180)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 7)
        self.set_text_color(130, 130, 130)
        self.cell(0, 5,
                  "DISCLAIMER: This report is for educational and authorized security testing only. "
                  "Vibranium | Unauthorized use is strictly prohibited.",
                  align="C")


def _section_title(pdf, title):
    pdf.set_fill_color(235, 240, 255)
    pdf.set_draw_color(80, 120, 200)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 80)
    pdf.set_x(15)
    pdf.cell(0, 9, f"  {title}", border="LB", fill=True, ln=True)
    pdf.ln(3)


def _draw_score_bar(pdf, score):
    bar_x      = 15
    bar_y      = pdf.get_y()
    bar_width  = 180
    bar_height = 11

    # Grey track
    pdf.set_fill_color(225, 225, 225)
    pdf.rect(bar_x, bar_y, bar_width, bar_height, "F")

    # Colored fill
    filled = int((score / 100) * bar_width)

    if score < 20:
        pdf.set_fill_color(0, 180, 0)
    elif score < 40:
        pdf.set_fill_color(255, 200, 0)
    elif score < 70:
        pdf.set_fill_color(255, 120, 0)
    else:
        pdf.set_fill_color(220, 30, 30)

    if filled > 0:
        pdf.rect(bar_x, bar_y, filled, bar_height, "F")

    # Border
    pdf.set_draw_color(160, 160, 160)
    pdf.rect(bar_x, bar_y, bar_width, bar_height)

    # Score label
    label_x = min(bar_x + filled + 3, bar_x + bar_width - 18)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(40, 40, 40)
    pdf.set_xy(label_x, bar_y + 1.5)
    pdf.cell(20, 8, f"{score}/100")

    pdf.ln(bar_height + 6)


def generate_report(url, score, rating, findings):
    os.makedirs(REPORTS_DIR, exist_ok=True)

    timestamp_file = datetime.now().strftime("%Y%m%d_%H%M%S")
    timestamp_read = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    filename       = f"vibranium_report_{timestamp_file}.pdf"
    filepath       = os.path.join(REPORTS_DIR, filename)

    rating_key = _get_rating_key(rating)
    rating_rgb = RATING_COLORS[rating_key]

    pdf = _PDF()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()
    pdf.set_margins(15, 15, 15)

    # ── Section 1: Scan metadata ──────────────────────────────────────
    _section_title(pdf, "Scan Information")

    rows = [
        ("Date & Time",  timestamp_read),
        ("Tool",         "Vibranium URL Scanner v1.0"),
        ("Analyst",      "Yousaf Rahil"),
    ]
    for label, value in rows:
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(50, 50, 50)
        pdf.set_x(15)
        pdf.cell(38, 7, label + ":", ln=False)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 7, value, ln=True)

    pdf.ln(4)

    # ── Section 2: Target URL ─────────────────────────────────────────
    _section_title(pdf, "Target Information")

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(50, 50, 50)
    pdf.set_x(15)
    pdf.cell(38, 7, "URL Analyzed:", ln=False)
    pdf.set_font("Courier", "", 9)
    pdf.set_text_color(0, 60, 160)
    safe_url = _sanitize(url)
    pdf.multi_cell(0, 7, safe_url)
    pdf.set_text_color(50, 50, 50)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_x(15)
    pdf.cell(38, 7, "Risk Score:", ln=False)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 7, f"{score} / 100", ln=True)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_x(15)
    pdf.cell(38, 7, "Risk Rating:", ln=False)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(*rating_rgb)
    pdf.cell(0, 7, _sanitize(rating), ln=True)
    pdf.set_text_color(50, 50, 50)

    pdf.ln(4)

    # ── Section 3: Score bar ──────────────────────────────────────────
    _section_title(pdf, "Risk Score Visualisation")
    pdf.ln(3)
    _draw_score_bar(pdf, score)

    # ── Section 4: Findings ───────────────────────────────────────────
    _section_title(pdf, "Detailed Findings")

    check_order = ["Patterns", "Redirects", "Domain Age", "SSL", "VirusTotal"]

    for check_key in check_order:
        if check_key not in findings:
            continue

        check_findings = findings[check_key]["findings"]
        check_score    = findings[check_key]["score"]
        label          = CHECK_LABELS.get(check_key, check_key)

        # Check group header
        pdf.set_fill_color(245, 247, 255)
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(20, 20, 100)
        pdf.cell(0, 8, f"  {label}   [+{check_score} pts]", fill=True, ln=True)

        for finding in check_findings:
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(60, 60, 60)
            pdf.set_x(15)
            pdf.multi_cell(0, 6, f"    * {_sanitize(finding)}")

        pdf.ln(2)

    # ── Section 5: Recommendation ─────────────────────────────────────
    # If less than 60mm left on the page, start a new page to keep
    # the recommendation section together without splitting
    if pdf.get_y() > 220:
        pdf.add_page()

    _section_title(pdf, "Recommendation")

    rec_lines = RECOMMENDATIONS.get(rating_key, ["No specific recommendation available."])

    # Rating badge
    pdf.set_fill_color(*rating_rgb)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 9, f"  {_sanitize(rating)}", fill=True, ln=True)
    pdf.ln(3)

    for line in rec_lines:
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(50, 50, 50)
        pdf.set_x(15)
        pdf.multi_cell(0, 6, f"  * {_sanitize(line)}")

    pdf.ln(4)

    pdf.output(filepath)
    print(Colors.safe(f"[✔] Vibranium report saved → reports/{filename}"))

    return filepath