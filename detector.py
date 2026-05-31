import threading
from checks.pattern_check import check_patterns, check_redirects
from checks.domain_check import check_domain_age
from checks.ssl_check import check_ssl
from checks.virustotal_check import check_virustotal
from utils.colors import Colors, print_separator


class URLDetector:

    def __init__(self, url, api_key=None):
        self.url         = url
        self.api_key     = api_key
        self.total_score = 0
        self.all_findings = []
        self.results      = {}
        self._lock        = threading.Lock()

    # ------------------------------------------------------------------
    # Internal helper — runs one check and safely stores its result
    # ------------------------------------------------------------------
    def _run_check(self, name, func, *args):
        try:
            result = func(*args)
        except Exception as e:
            result = {"score": 0, "findings": [f"{name} check error: {str(e)}"]}

        with self._lock:
            self.results[name] = result

    # ------------------------------------------------------------------
    # Public — launches all checks in parallel then tallies scores
    # ------------------------------------------------------------------
    def run_all_checks(self):
        checks = [
            ("Patterns",    check_patterns,    self.url),
            ("Redirects",   check_redirects,   self.url),
            ("Domain Age",  check_domain_age,  self.url),
            ("SSL",         check_ssl,         self.url),
            ("VirusTotal",  check_virustotal,  self.url, self.api_key),
        ]

        threads = []
        for entry in checks:
            name = entry[0]
            func = entry[1]
            args = entry[2:]
            t = threading.Thread(target=self._run_check, args=(name, func, *args))
            t.daemon = True
            threads.append(t)

        for t in threads:
            t.start()

        for t in threads:
            t.join()

        for name, result in self.results.items():
            self.total_score += result["score"]
            for finding in result["findings"]:
                self.all_findings.append((name, result["score"], finding))

    # ------------------------------------------------------------------
    # Public — maps total score to a human-readable risk rating
    # ------------------------------------------------------------------
    def get_risk_rating(self):
        score = self.total_score

        if score < 20:
            return ("SAFE", "green")
        elif score < 40:
            return ("LOW RISK", "yellow")
        elif score < 70:
            return ("MEDIUM RISK", "yellow")
        else:
            return ("HIGH RISK - Likely Malicious", "red")

    # ------------------------------------------------------------------
    # Public — prints the full formatted report to terminal
    # ------------------------------------------------------------------
    def display_results(self):
        rating, color = self.get_risk_rating()

        recommendations = {
            "green":  "✔  This URL appears safe to visit",
            "yellow": "⚠  Exercise caution — verify before visiting",
            "red":    "✘  DO NOT visit — strong malicious indicators",
        }

        if color == "yellow" and self.total_score >= 40:
            recommendations["yellow"] = "⚠  We recommend avoiding this URL"

        print_separator()
        print(Colors.header("  ANALYSIS RESULTS"))
        print_separator()

        print(Colors.label("  URL Analyzed : ") + Colors.info(self.url))
        print(Colors.label("  Risk Score   : ") + Colors.header(str(self.total_score)))

        if color == "green":
            rating_display = Colors.safe(f"  Risk Rating  : {rating}")
        elif color == "yellow":
            rating_display = Colors.warning(f"  Risk Rating  : {rating}")
        else:
            rating_display = Colors.danger(f"  Risk Rating  : {rating}")

        print(rating_display)
        print_separator()

        print(Colors.header("  FINDINGS"))
        print()

        check_order = ["Patterns", "Redirects", "Domain Age", "SSL", "VirusTotal"]

        for check_name in check_order:
            if check_name not in self.results:
                continue

            result = self.results[check_name]
            check_score = result["score"]

            print(Colors.label(f"  [{check_name}]") + Colors.header(f"  +{check_score} pts"))

            for _, _, finding in [f for f in self.all_findings if f[0] == check_name]:
                if check_score == 0:
                    print(Colors.safe(f"    • {finding}"))
                elif check_score <= 20:
                    print(Colors.warning(f"    • {finding}"))
                else:
                    print(Colors.danger(f"    • {finding}"))

            print()

        print_separator()

        recommendation = recommendations[color]
        if color == "green":
            print(Colors.safe(f"  {recommendation}"))
        elif color == "yellow":
            print(Colors.warning(f"  {recommendation}"))
        else:
            print(Colors.danger(f"  {recommendation}"))

        print_separator()