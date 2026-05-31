import socket
import whois
import whois.exceptions
from datetime import datetime, timezone
from urllib.parse import urlparse


def check_domain_age(url):
    score    = 0
    findings = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    if domain.startswith("www."):
        domain = domain[4:]

    try:
        domain_info   = whois.whois(domain)
        creation_date = domain_info.creation_date

        if creation_date is None:
            raise ValueError("No creation date returned by WHOIS")

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date.tzinfo is not None:
            today = datetime.now(timezone.utc)
        else:
            today = datetime.now()

        age_days = (today - creation_date).days

        if age_days < 30:
            score += 30
            findings.append(f"Very new domain - only {age_days} days old")
        elif age_days < 180:
            score += 15
            findings.append(f"Relatively new domain - {age_days} days old")
        else:
            findings.append(f"Domain age appears normal - {age_days} days old")

    except (whois.exceptions.PywhoisError,
            whois.exceptions.WhoisError,
            socket.timeout,
            TimeoutError,
            ConnectionError,
            OSError):
        findings.append("Domain age check skipped - WHOIS lookup timed out")

    except Exception:
        score += 10
        findings.append("Could not verify domain age")

    return {"score": score, "findings": findings}