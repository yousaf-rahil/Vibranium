import re
import os
from urllib.parse import urlparse

SHORTENERS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "shorteners.txt")

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm",
    "account", "banking", "password", "signin", "wallet",
    "paypal", "amazon", "ebay"
]

IP_PATTERN = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")


def _load_shorteners():
    try:
        with open(SHORTENERS_PATH, "r") as f:
            return [line.strip().lower() for line in f if line.strip()]
    except FileNotFoundError:
        return []


def check_patterns(url):
    score = 0
    findings = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    url_lower = url.lower()

    # 1. IP address instead of domain
    if IP_PATTERN.search(domain):
        score += 25
        findings.append("IP address used instead of domain name")

    # 2. @ symbol in URL
    if "@" in url:
        score += 25
        findings.append("@ symbol detected in URL")

    # 3. URL shortener
    shorteners = _load_shorteners()
    clean_domain = domain.replace("www.", "")
    if clean_domain in shorteners:
        score += 20
        findings.append("URL shortener service detected")

    # 4. Excessive hyphens
    if domain.count("-") > 3:
        score += 15
        findings.append("Excessive hyphens in domain")

    # 5 & 6. URL length
    url_length = len(url)
    if url_length > 75:
        score += 10
        findings.append(f"Suspicious URL length: {url_length} characters")
    if url_length > 100:
        score += 10
        findings.append("Extremely long URL detected")

    # 7. Suspicious keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            score += 20
            findings.append(f"Suspicious keyword found: {keyword}")
            break

    # 8. Unicode / non-ASCII characters
    if not url.isascii():
        score += 20
        findings.append("Non-ASCII characters detected")

    # 9. Multiple subdomains
    if domain.count(".") > 3:
        score += 15
        findings.append("Excessive subdomains detected")

    if not findings:
        findings.append("No suspicious patterns detected")

    return {"score": score, "findings": findings}


import requests


def check_redirects(url):
    score    = 0
    findings = []

    try:
        response = requests.get(
            url,
            allow_redirects=True,
            timeout=10,
            stream=True
        )

        redirect_count = len(response.history)
        final_url      = response.url

        if redirect_count >= 4:
            score += 20
            findings.append(f"Excessive redirects — {redirect_count} hops detected")

        elif redirect_count >= 2:
            score += 10
            findings.append(f"{redirect_count} redirects detected")

        else:
            findings.append(f"No suspicious redirects detected ({redirect_count} hops)")

        original_domain = urlparse(url).netloc.lower()
        final_domain    = urlparse(final_url).netloc.lower()

        if original_domain != final_domain:
            score += 15
            findings.append(f"Final destination differs from original URL")
            findings.append(f"Final URL: {final_url}")

        response.close()

    except requests.exceptions.TooManyRedirects:
        score += 20
        findings.append("Too many redirects — redirect loop detected")

    except requests.exceptions.Timeout:
        findings.append("Redirect check timed out")

    except Exception as e:
        findings.append(f"Redirect check failed: {str(e)}")

    return {"score": score, "findings": findings}