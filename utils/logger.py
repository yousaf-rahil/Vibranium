import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime
from utils.colors import Colors

LOGS_DIR  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs")
LOG_FILE  = os.path.join(LOGS_DIR, "scan_history.log")


def log_result(url, score, rating):
    os.makedirs(LOGS_DIR, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line  = f"[{timestamp}] | SCORE: {score} | RATING: {rating} | URL: {url}\n"

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_line)

    print(Colors.info("[ℹ] Result saved to logs/"))


def view_history():
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()

    except FileNotFoundError:
        print(Colors.warning("[!] No scan history found"))
        return

    recent = lines[-10:]

    print()
    for line in recent:
        line = line.strip()

        if not line:
            continue

        if "HIGH RISK" in line:
            print(Colors.danger(f"  {line}"))
        elif "MEDIUM RISK" in line or "LOW RISK" in line:
            print(Colors.warning(f"  {line}"))
        else:
            print(Colors.safe(f"  {line}"))

    print()