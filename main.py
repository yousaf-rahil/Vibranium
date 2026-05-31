# =============================================================================
# VIBRANIUM — URL Threat Intelligence Scanner v1.0
# By Yousaf Rahil | Educational Use Only
# =============================================================================
#
# USAGE EXAMPLES:
#   Single URL scan:
#     python3 main.py --url https://suspicious.com
#
#   Single URL with VirusTotal:
#     python3 main.py --url https://suspicious.com --api YOUR_KEY
#
#   Single URL with PDF report:
#     python3 main.py --url https://suspicious.com --report
#
#   Bulk scan from file:
#     python3 main.py --bulk urls.txt
#
#   Bulk scan with report:
#     python3 main.py --bulk urls.txt --report
#
#   View scan history:
#     python3 main.py --history
# =============================================================================

import os
import sys
import time
import argparse
import validators
from urllib.parse import urlparse
from dotenv import load_dotenv
from tqdm import tqdm
from tabulate import tabulate

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.colors import Colors, print_banner, print_separator
from utils.logger import log_result, view_history
from utils.reporter import generate_report
from detector import URLDetector

load_dotenv()

WHITELIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "whitelist.txt"
)


# =============================================================================
# URL VALIDATION
# =============================================================================

def validate_url(url):
    if not url or not url.strip():
        print(Colors.danger("[ERROR] URL cannot be empty."))
        return False

    if " " in url:
        print(Colors.danger("[ERROR] URLs cannot contain spaces."))
        return False

    if not url.startswith("http://") and not url.startswith("https://"):
        print(Colors.danger(
            "[ERROR] Missing scheme. Please start with http:// or https://"
        ))
        return False

    if not validators.url(url):
        print(Colors.danger("[ERROR] Invalid URL format."))
        return False

    return True


# =============================================================================
# WHITELIST CHECK
# =============================================================================

def check_whitelist(url):
    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    if domain.startswith("www."):
        domain = domain[4:]

    try:
        with open(WHITELIST_PATH, "r") as f:
            whitelist = [line.strip().lower() for line in f if line.strip()]
    except FileNotFoundError:
        return False

    if domain in whitelist:
        print(Colors.info(
            f"[i] '{domain}' is in the trusted whitelist — continuing scan"
        ))
        return True

    return False


# =============================================================================
# SINGLE URL SCAN
# =============================================================================

def scan_single(url, api_key, generate_pdf=False):
    print()
    print(Colors.header(f"  [→] Target : {url}"))
    print_separator()

    if not validate_url(url):
        return None

    check_whitelist(url)

    print(Colors.info("  [i] Launching Vibranium scan engine..."))
    print()

    detector = URLDetector(url, api_key)

    with tqdm(
        total=5,
        desc=Colors.label("  Scanning"),
        bar_format="{l_bar}{bar:30}{r_bar}",
        ncols=60,
        leave=True
    ) as progress:
        import threading

        completed = [0]
        lock      = threading.Lock()

        original_run_check = detector._run_check

        def tracked_run_check(name, func, *args):
            original_run_check(name, func, *args)
            with lock:
                completed[0] += 1
                progress.update(1)

        detector._run_check = tracked_run_check
        detector.run_all_checks()

    print()
    detector.display_results()

    rating, _ = detector.get_risk_rating()
    log_result(url, detector.total_score, rating)

    if generate_pdf:
        generate_report(
            url      = url,
            score    = detector.total_score,
            rating   = rating,
            findings = detector.results
        )

    return detector


# =============================================================================
# BULK SCAN
# =============================================================================

def scan_bulk(filepath, api_key, generate_pdf=False):
    if not os.path.exists(filepath):
        print(Colors.danger(f"[ERROR] File not found: {filepath}"))
        return

    with open(filepath, "r", encoding="utf-8") as f:
        raw_lines = f.readlines()

    urls = [line.strip() for line in raw_lines if line.strip() and not line.startswith("#")]

    if not urls:
        print(Colors.warning("[!] No URLs found in the file."))
        return

    print()
    print(Colors.header(f"  [→] Bulk scan — {len(urls)} URL(s) loaded from {filepath}"))
    print_separator()

    summary_rows = []

    for url in tqdm(
        urls,
        desc=Colors.label("  Progress"),
        bar_format="{l_bar}{bar:25}{r_bar}",
        ncols=65
    ):
        print()
        print(Colors.label(f"  [•] Scanning: {url}"))

        if not validate_url(url):
            summary_rows.append([_truncate(url), "—", Colors.warning("INVALID")])
            continue

        check_whitelist(url)

        detector = URLDetector(url, api_key)
        detector.run_all_checks()

        rating, color = detector.get_risk_rating()
        log_result(url, detector.total_score, rating)

        if color == "green":
            colored_rating = Colors.safe(rating)
        elif color == "yellow":
            colored_rating = Colors.warning(rating)
        else:
            colored_rating = Colors.danger(rating)

        summary_rows.append([
            _truncate(url, 55),
            detector.total_score,
            colored_rating
        ])

        if generate_pdf:
            generate_report(
                url      = url,
                score    = detector.total_score,
                rating   = rating,
                findings = detector.results
            )

        time.sleep(0.3)

    print()
    print_separator()
    print(Colors.header("  BULK SCAN SUMMARY"))
    print_separator()

    headers = [
        Colors.label("URL"),
        Colors.label("Score"),
        Colors.label("Rating")
    ]

    print(tabulate(
        summary_rows,
        headers   = headers,
        tablefmt  = "rounded_outline",
        colalign  = ("left", "center", "left")
    ))

    print_separator()
    print(Colors.info(f"  [i] {len(summary_rows)} URL(s) scanned. Results saved to logs/"))


# =============================================================================
# INTERACTIVE MODE (no arguments provided)
# =============================================================================

def interactive_mode(api_key):
    print(Colors.warning("  [!] No arguments provided."))
    print()
    print(Colors.header("  QUICK START:"))
    print(Colors.info("    python3 main.py --url  https://example.com"))
    print(Colors.info("    python3 main.py --bulk urls.txt"))
    print(Colors.info("    python3 main.py --help"))
    print()
    print_separator()

    raw = input(Colors.info("  [?] Or enter a URL now to scan interactively: ")).strip()

    if not raw:
        print(Colors.warning("  [!] No URL entered. Exiting."))
        return

    scan_single(raw, api_key, generate_pdf=False)
    print()

    answer = input(Colors.info("  [?] Generate PDF report? (y/n): ")).strip().lower()
    if answer == "y":
        detector_temp = URLDetector(raw, api_key)
        detector_temp.run_all_checks()
        rating, _ = detector_temp.get_risk_rating()
        generate_report(raw, detector_temp.total_score, rating, detector_temp.results)


# =============================================================================
# HELPERS
# =============================================================================

def _truncate(text, max_len=55):
    return text if len(text) <= max_len else text[:max_len - 3] + "..."


def _get_api_key(cli_key):
    key = cli_key or os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        print(Colors.warning(
            "  [!] No VirusTotal API key — VT check will be skipped."
            " Use --api KEY or add to .env"
        ))
    else:
        print(Colors.safe("  [✔] VirusTotal API key loaded"))
    return key


# =============================================================================
# ARGUMENT PARSER
# =============================================================================

def build_parser():
    parser = argparse.ArgumentParser(
        prog        = "vibranium",
        description = "Vibranium — URL Threat Intelligence Scanner v1.0",
        epilog      = "Example: python3 main.py --url https://suspicious.com --report"
    )

    parser.add_argument(
        "--url",
        type    = str,
        help    = "Single URL to scan"
    )

    parser.add_argument(
        "--bulk",
        type    = str,
        metavar = "FILE",
        help    = "Path to a .txt file containing one URL per line"
    )

    parser.add_argument(
        "--api",
        type    = str,
        metavar = "KEY",
        help    = "VirusTotal API key (overrides .env)"
    )

    parser.add_argument(
        "--report",
        action  = "store_true",
        help    = "Generate a PDF report after scanning"
    )

    parser.add_argument(
        "--history",
        action  = "store_true",
        help    = "View the last 10 scan results from history"
    )

    return parser


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    print_banner()

    parser = build_parser()
    args   = parser.parse_args()

    api_key = _get_api_key(args.api)
    print_separator()

    # -- History mode --
    if args.history:
        print(Colors.header("  SCAN HISTORY — Last 10 Results"))
        print_separator()
        view_history()
        sys.exit(0)

    # -- Single URL mode --
    elif args.url:
        scan_single(args.url, api_key, generate_pdf=args.report)
        print()
        if not args.report:
            answer = input(Colors.info("  [?] Generate PDF report? (y/n): ")).strip().lower()
            if answer == "y":
                detector = URLDetector(args.url, api_key)
                detector.run_all_checks()
                rating, _ = detector.get_risk_rating()
                generate_report(args.url, detector.total_score, rating, detector.results)

    # -- Bulk mode --
    elif args.bulk:
        scan_bulk(args.bulk, api_key, generate_pdf=args.report)

    # -- Interactive fallback --
    else:
        interactive_mode(api_key)

    print()
    print(Colors.header("  [✔] Thank you for using Vibranium. Stay safe out there!"))
    print()