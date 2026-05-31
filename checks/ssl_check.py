import ssl
import socket
from urllib.parse import urlparse


def check_ssl(url):
    score = 0
    findings = []

    # 1. HTTPS check
    if not url.startswith("https://"):
        score += 20
        findings.append("No HTTPS — connection is not secure")
        return {"score": score, "findings": findings}

    # 2 & 3. Certificate validity + self-signed detection
    parsed = urlparse(url)
    hostname = parsed.netloc

    if ":" in hostname:
        hostname = hostname.split(":")[0]

    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                findings.append("SSL certificate is valid and trusted")

    except ssl.SSLCertVerificationError:
        score += 15
        findings.append("Self-signed certificate detected")

    except ssl.SSLError:
        score += 25
        findings.append("SSL certificate is invalid or expired")

    except socket.timeout:
        score += 25
        findings.append("SSL certificate is invalid or expired")

    except Exception:
        score += 25
        findings.append("SSL certificate is invalid or expired")

    return {"score": score, "findings": findings}