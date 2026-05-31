import sys
import os
import time
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.colors import Colors

VT_SCAN_URL     = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/{}"


def check_virustotal(url, api_key):
    score    = 0
    findings = []

    # Guard: skip if no API key provided
    if not api_key or not api_key.strip():
        findings.append("VirusTotal check skipped — no API key")
        return {"score": score, "findings": findings}

    print(Colors.info("[ℹ] Checking VirusTotal — this may take 15 seconds..."))

    try:
        # Step 1: Submit URL for scanning
        headers = {"x-apikey": api_key}

        post_response = requests.post(
            VT_SCAN_URL,
            headers=headers,
            data={"url": url},
            timeout=15
        )
        post_response.raise_for_status()

        # Step 2: Extract analysis ID from submission response
        submission = post_response.json()
        analysis_id = submission["data"]["id"]

        # Step 3: Wait for VirusTotal engines to finish scanning
        time.sleep(15)

        # Step 4: Fetch the completed analysis results
        get_response = requests.get(
            VT_ANALYSIS_URL.format(analysis_id),
            headers=headers,
            timeout=15
        )
        get_response.raise_for_status()

        # Step 5: Extract engine verdicts from results
        results    = get_response.json()
        stats      = results["data"]["attributes"]["stats"]
        malicious  = stats["malicious"]
        suspicious = stats["suspicious"]
        total      = stats["harmless"] + stats["malicious"] + stats["suspicious"] + stats["undetected"]
        flagged    = malicious + suspicious

        # Step 6: Score based on how many engines flagged the URL
        if flagged == 0:
            findings.append(f"VirusTotal: 0/{total} engines flagged — appears clean")

        elif 1 <= flagged <= 5:
            score += 30
            findings.append(f"VirusTotal: {flagged}/{total} engines flagged as suspicious")

        elif 6 <= flagged <= 15:
            score += 50
            findings.append(f"VirusTotal: {flagged}/{total} engines flagged as malicious")

        else:
            score += 70
            findings.append(f"VirusTotal: {flagged}/{total} engines flagged — HIGH CONFIDENCE malicious")

    except requests.exceptions.RequestException as e:
        findings.append(f"VirusTotal request failed: {str(e)}")

    except KeyError as e:
        findings.append(f"VirusTotal response format unexpected: missing key {str(e)}")

    except Exception as e:
        findings.append(f"VirusTotal check failed: {str(e)}")

    return {"score": score, "findings": findings}