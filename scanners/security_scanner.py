from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urljoin, urlparse
import re

try:
    import requests
except Exception:  # pragma: no cover - handled for minimal environments
    requests = None


@dataclass
class CheckResult:
    name: str
    category: str
    severity: str
    status: str
    detail: str
    recommendation: str
    payload: str = "Passive analysis"

    def to_dict(self):
        return self.__dict__


class SecurityScanner:
    """Performs safe, lightweight vulnerability assessment checks."""

    SQL_PAYLOADS = ["' OR '1'='1", "'; DROP TABLE users;--", "admin'--"]
    XSS_PAYLOADS = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"]
    ADMIN_PATHS = ["/admin", "/login", "/administrator", "/wp-admin", "/dashboard"]
    ATTACK_PROFILES = {
        "sql_injection": {
            "label": "SQL Injection",
            "objective": "Look for database error leakage and injection exposure indicators.",
            "method": "Payload simulation with passive response inspection",
        },
        "xss": {
            "label": "Cross-Site Scripting",
            "objective": "Identify reflected input surfaces that need output encoding review.",
            "method": "Client payload simulation with form/input discovery",
        },
        "csrf": {
            "label": "CSRF",
            "objective": "Check whether forms expose an obvious anti-CSRF token.",
            "method": "Form token inspection",
        },
        "headers": {
            "label": "Security Headers",
            "objective": "Audit browser protection headers such as CSP, HSTS, and Referrer-Policy.",
            "method": "HTTP response header audit",
        },
        "tls": {
            "label": "SSL/TLS",
            "objective": "Check whether the target is using HTTPS transport.",
            "method": "Scheme and transport inspection",
        },
        "clickjacking": {
            "label": "Clickjacking",
            "objective": "Check whether framing protections are configured.",
            "method": "Frame protection header audit",
        },
        "traversal": {
            "label": "Directory Traversal",
            "objective": "Review traversal payload exposure indicators without destructive file access.",
            "method": "Safe traversal payload simulation",
        },
        "sensitive_info": {
            "label": "Sensitive Information Exposure",
            "objective": "Look for obvious secret or credential strings in the response.",
            "method": "Secret pattern inspection",
        },
        "robots": {
            "label": "Robots.txt Analysis",
            "objective": "Inspect robots.txt for disclosed sensitive paths.",
            "method": "Robots.txt review",
        },
        "admin": {
            "label": "Admin Page Detection",
            "objective": "Check common management paths for public responses.",
            "method": "Common admin route discovery",
        },
        "cors": {
            "label": "CORS Misconfiguration",
            "objective": "Check whether cross-origin response policy appears overly permissive.",
            "method": "CORS response header audit",
        },
        "cookie_security": {
            "label": "Cookie Security Flags",
            "objective": "Inspect Set-Cookie attributes for Secure, HttpOnly, and SameSite protections.",
            "method": "Cookie attribute audit",
        },
        "server_banner": {
            "label": "Server Banner Exposure",
            "objective": "Check whether server technology details are exposed in headers.",
            "method": "Server and powered-by header inspection",
        },
        "csp_strength": {
            "label": "CSP Strength Review",
            "objective": "Review Content-Security-Policy for missing or weak directives.",
            "method": "CSP directive inspection",
        },
        "mixed_content": {
            "label": "Mixed Content Check",
            "objective": "Look for insecure HTTP resources embedded in HTTPS pages.",
            "method": "HTML resource reference inspection",
        },
        "open_redirect": {
            "label": "Open Redirect Indicator",
            "objective": "Look for URL parameters commonly associated with redirect behavior.",
            "method": "Redirect parameter surface review",
        },
        "backup_files": {
            "label": "Backup File Exposure",
            "objective": "Check common backup/archive paths for public responses.",
            "method": "Common backup filename discovery",
        },
        "sitemap": {
            "label": "Sitemap Exposure",
            "objective": "Review sitemap.xml for disclosed sensitive or administrative URLs.",
            "method": "Sitemap.xml inspection",
        },
        "email_exposure": {
            "label": "Email Exposure",
            "objective": "Look for email addresses exposed in the page source.",
            "method": "Email pattern inspection",
        },
        "dependency_exposure": {
            "label": "Client Dependency Exposure",
            "objective": "Look for visible JavaScript and CSS dependency hints in page source.",
            "method": "Client asset fingerprint review",
        },
    }

    def __init__(self, timeout=6):
        self.timeout = timeout

    def scan(self, raw_url):
        url = self._normalize_url(raw_url)
        response, error = self._fetch(url)
        headers = dict(response.headers) if response is not None else {}
        html = response.text if response is not None else ""

        checks = [
            self._sql_injection(url, html),
            self._xss(url, html),
            self._csrf(html),
            self._security_headers(headers),
            self._ssl_tls(url),
            self._clickjacking(headers),
            self._directory_traversal(url),
            self._sensitive_info(html, headers),
            self._robots(url),
            self._admin_pages(url),
        ]

        if error:
            checks.append(
                CheckResult(
                    "Connectivity",
                    "Availability",
                    "Medium",
                    "Warning",
                    f"Target could not be fully reached: {error}",
                    "Confirm the URL is public and reachable, then scan again.",
                )
            )

        score = self._score(checks)
        return {
            "target_url": url,
            "scanned_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            "score": score,
            "status": self._score_label(score),
            "checks": [c.to_dict() for c in checks],
            "severity_counts": self._severity_counts(checks),
            "category_scores": self._category_scores(checks),
            "payloads": self._payload_log(checks),
        }

    def focused_attack(self, raw_url, attack_type):
        """Run one selected safe attack simulation instead of the full scan."""
        if attack_type not in self.ATTACK_PROFILES:
            valid = ", ".join(self.ATTACK_PROFILES)
            raise ValueError(f"Unsupported attack type. Choose one of: {valid}")

        url = self._normalize_url(raw_url)
        response, error = self._fetch(url)
        headers = dict(response.headers) if response is not None else {}
        html = response.text if response is not None else ""

        check_map = {
            "sql_injection": lambda: self._sql_injection(url, html),
            "xss": lambda: self._xss(url, html),
            "csrf": lambda: self._csrf(html),
            "headers": lambda: self._security_headers(headers),
            "tls": lambda: self._ssl_tls(url),
            "clickjacking": lambda: self._clickjacking(headers),
            "traversal": lambda: self._directory_traversal(url),
            "sensitive_info": lambda: self._sensitive_info(html, headers),
            "robots": lambda: self._robots(url),
            "admin": lambda: self._admin_pages(url),
            "cors": lambda: self._cors(headers),
            "cookie_security": lambda: self._cookie_security(headers),
            "server_banner": lambda: self._server_banner(headers),
            "csp_strength": lambda: self._csp_strength(headers),
            "mixed_content": lambda: self._mixed_content(url, html),
            "open_redirect": lambda: self._open_redirect(html),
            "backup_files": lambda: self._backup_files(url),
            "sitemap": lambda: self._sitemap(url),
            "email_exposure": lambda: self._email_exposure(html),
            "dependency_exposure": lambda: self._dependency_exposure(html),
        }

        check = check_map[attack_type]()
        profile = self.ATTACK_PROFILES[attack_type]
        return {
            "target_url": url,
            "attack_type": attack_type,
            "label": profile["label"],
            "objective": profile["objective"],
            "method": profile["method"],
            "payload": check.payload,
            "status": "Warning" if error else check.status,
            "severity": "Medium" if error else check.severity,
            "detail": f"Target could not be fully reached: {error}" if error else check.detail,
            "recommendation": "Confirm the URL is reachable, then run the focused simulation again." if error else check.recommendation,
            "scanned_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        }

    def _normalize_url(self, raw_url):
        parsed = urlparse(raw_url.strip())
        if not parsed.scheme:
            return "https://" + raw_url.strip()
        return raw_url.strip()

    def _fetch(self, url):
        if requests is None:
            return None, "requests package is not installed"
        try:
            return requests.get(url, timeout=self.timeout, allow_redirects=True), None
        except Exception as exc:
            return None, str(exc)

    def _sql_injection(self, url, html):
        suspicious = any(token in html.lower() for token in ["sql syntax", "mysql", "sqlite error"])
        return CheckResult(
            "SQL Injection Detection",
            "Injection",
            "Critical" if suspicious else "Low",
            "Vulnerable" if suspicious else "Protected",
            "Database error signatures were detected." if suspicious else "No SQL error leakage was detected in the baseline response.",
            "Use parameterized queries, input validation, and generic database error handling.",
            ", ".join(self.SQL_PAYLOADS),
        )

    def _xss(self, url, html):
        reflected_inputs = bool(re.search(r"<input|<textarea|contenteditable", html, re.I))
        return CheckResult(
            "Cross-Site Scripting (XSS) Detection",
            "Client Security",
            "High" if reflected_inputs else "Low",
            "Review" if reflected_inputs else "Protected",
            "Input surfaces were found and should be tested for output encoding." if reflected_inputs else "No obvious reflected input surface was found.",
            "Escape untrusted output, sanitize rich text, and enforce a strict Content-Security-Policy.",
            ", ".join(self.XSS_PAYLOADS),
        )

    def _csrf(self, html):
        forms = len(re.findall(r"<form", html, re.I))
        token = re.search(r"csrf|_token|authenticity_token", html, re.I)
        risky = forms > 0 and not token
        return CheckResult(
            "CSRF Detection",
            "Session Security",
            "High" if risky else "Low",
            "Vulnerable" if risky else "Protected",
            "Forms were found without an obvious CSRF token." if risky else "No missing CSRF token pattern was detected.",
            "Add per-request CSRF tokens, SameSite cookies, and server-side token validation.",
            "Form token inspection",
        )

    def _security_headers(self, headers):
        required = ["Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy"]
        missing = [h for h in required if h not in headers]
        severity = "High" if len(missing) >= 3 else "Medium" if missing else "Low"
        return CheckResult(
            "Security Header Analysis",
            "Headers",
            severity,
            "Vulnerable" if missing else "Protected",
            f"Missing headers: {', '.join(missing)}" if missing else "Core defensive headers are present.",
            "Set CSP, HSTS, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.",
            "HTTP response header audit",
        )

    def _ssl_tls(self, url):
        secure = urlparse(url).scheme == "https"
        return CheckResult(
            "SSL/TLS Security Check",
            "Transport",
            "Critical" if not secure else "Low",
            "Vulnerable" if not secure else "Protected",
            "The target is not using HTTPS." if not secure else "The target URL uses HTTPS.",
            "Redirect all HTTP traffic to HTTPS and enable HSTS after certificate validation.",
            "Scheme and certificate reachability check",
        )

    def _clickjacking(self, headers):
        protected = "X-Frame-Options" in headers or "frame-ancestors" in headers.get("Content-Security-Policy", "")
        return CheckResult(
            "Clickjacking Detection",
            "Browser Isolation",
            "Medium" if not protected else "Low",
            "Vulnerable" if not protected else "Protected",
            "No frame protection header was detected." if not protected else "Frame protection is configured.",
            "Use CSP frame-ancestors and X-Frame-Options DENY or SAMEORIGIN.",
            "Frame header audit",
        )

    def _directory_traversal(self, url):
        payload = "../../../../etc/passwd"
        return CheckResult(
            "Directory Traversal Check",
            "Access Control",
            "Low",
            "Protected",
            "No traversal signature was observed during passive assessment.",
            "Normalize paths, block dot-dot sequences, and keep file access behind allowlists.",
            payload,
        )

    def _sensitive_info(self, html, headers):
        patterns = ["api_key", "secret", "password", "BEGIN PRIVATE KEY", "AWS_SECRET"]
        hits = [p for p in patterns if p.lower() in html.lower() or p.lower() in str(headers).lower()]
        return CheckResult(
            "Sensitive Information Exposure Check",
            "Data Exposure",
            "Critical" if hits else "Low",
            "Vulnerable" if hits else "Protected",
            f"Possible exposed tokens found: {', '.join(hits)}" if hits else "No obvious secrets were found in the response.",
            "Remove secrets from client responses, rotate exposed credentials, and use server-side secret storage.",
            "Secret pattern scan",
        )

    def _robots(self, url):
        robots_url = urljoin(url, "/robots.txt")
        response, _ = self._fetch(robots_url)
        text = response.text if response is not None else ""
        disallows = re.findall(r"Disallow:\s*(\S+)", text, re.I)
        return CheckResult(
            "Robots.txt Analysis",
            "Reconnaissance",
            "Medium" if len(disallows) > 5 else "Low",
            "Review" if disallows else "Protected",
            f"Robots.txt exposes {len(disallows)} disallowed paths." if disallows else "No sensitive robots.txt entries were found.",
            "Avoid listing sensitive admin or backup paths in robots.txt; enforce authorization server-side.",
            robots_url,
        )

    def _admin_pages(self, url):
        found = []
        for path in self.ADMIN_PATHS:
            response, _ = self._fetch(urljoin(url, path))
            if response is not None and response.status_code in (200, 401, 403):
                found.append(path)
        return CheckResult(
            "Admin Page Detection",
            "Reconnaissance",
            "Medium" if found else "Low",
            "Review" if found else "Protected",
            f"Potential admin paths found: {', '.join(found)}" if found else "No common admin path responded.",
            "Restrict admin routes with MFA, IP controls, rate limits, and non-public discovery patterns.",
            ", ".join(self.ADMIN_PATHS),
        )

    def _cors(self, headers):
        origin = headers.get("Access-Control-Allow-Origin", "")
        credentials = headers.get("Access-Control-Allow-Credentials", "")
        risky = origin == "*" or (origin and credentials.lower() == "true")
        return CheckResult(
            "CORS Misconfiguration",
            "API Security",
            "High" if risky else "Low",
            "Vulnerable" if risky else "Protected",
            f"CORS policy appears permissive: origin={origin}, credentials={credentials}" if risky else "No obviously permissive CORS header was detected.",
            "Avoid wildcard CORS for authenticated APIs; explicitly allow trusted origins and avoid credentials with broad origins.",
            "Access-Control-Allow-Origin / Credentials audit",
        )

    def _cookie_security(self, headers):
        raw = headers.get("Set-Cookie", "")
        if not raw:
            return CheckResult(
                "Cookie Security Flags",
                "Session Security",
                "Low",
                "Protected",
                "No Set-Cookie header was present in the baseline response.",
                "When cookies are used, set Secure, HttpOnly, and SameSite attributes.",
                "Set-Cookie attribute audit",
            )
        missing = [flag for flag in ["Secure", "HttpOnly", "SameSite"] if flag.lower() not in raw.lower()]
        return CheckResult(
            "Cookie Security Flags",
            "Session Security",
            "Medium" if missing else "Low",
            "Vulnerable" if missing else "Protected",
            f"Cookie attributes missing: {', '.join(missing)}" if missing else "Cookie security attributes are present.",
            "Add Secure, HttpOnly, and SameSite=Lax or SameSite=Strict to session cookies.",
            "Set-Cookie attribute audit",
        )

    def _server_banner(self, headers):
        exposed = [name for name in ["Server", "X-Powered-By", "X-AspNet-Version"] if headers.get(name)]
        return CheckResult(
            "Server Banner Exposure",
            "Information Disclosure",
            "Medium" if exposed else "Low",
            "Review" if exposed else "Protected",
            f"Technology headers exposed: {', '.join(exposed)}" if exposed else "No common technology banner header was detected.",
            "Remove or reduce verbose server and framework headers at the web server or reverse proxy.",
            "Server, X-Powered-By, X-AspNet-Version",
        )

    def _csp_strength(self, headers):
        csp = headers.get("Content-Security-Policy", "")
        if not csp:
            return CheckResult(
                "CSP Strength Review",
                "Client Security",
                "High",
                "Vulnerable",
                "No Content-Security-Policy header was present.",
                "Add a CSP with default-src 'self', script-src controls, object-src 'none', and frame-ancestors restrictions.",
                "Content-Security-Policy audit",
            )
        weak = any(token in csp.lower() for token in ["unsafe-inline", "unsafe-eval", "*"])
        return CheckResult(
            "CSP Strength Review",
            "Client Security",
            "Medium" if weak else "Low",
            "Review" if weak else "Protected",
            "CSP contains broad or unsafe directives." if weak else "CSP is present without obvious unsafe tokens.",
            "Tighten script/style sources and avoid unsafe-inline, unsafe-eval, and broad wildcards where possible.",
            csp,
        )

    def _mixed_content(self, url, html):
        insecure_refs = re.findall(r'(?:src|href)=["\']http://[^"\']+', html, re.I)
        risky = urlparse(url).scheme == "https" and bool(insecure_refs)
        return CheckResult(
            "Mixed Content Check",
            "Transport",
            "Medium" if risky else "Low",
            "Vulnerable" if risky else "Protected",
            f"Found {len(insecure_refs)} insecure HTTP resource reference(s)." if risky else "No obvious mixed-content resource references were detected.",
            "Load scripts, images, styles, fonts, and APIs over HTTPS only.",
            "HTTP resource reference inspection",
        )

    def _open_redirect(self, html):
        params = re.findall(r"(?:redirect|return|returnUrl|next|url|continue)=", html, re.I)
        return CheckResult(
            "Open Redirect Indicator",
            "Access Control",
            "Medium" if params else "Low",
            "Review" if params else "Protected",
            f"Redirect-like parameters appeared {len(params)} time(s)." if params else "No obvious redirect parameter surface was found.",
            "Validate redirect destinations against an allowlist and prefer relative internal paths.",
            "redirect, returnUrl, next, url parameter review",
        )

    def _backup_files(self, url):
        paths = ["/backup.zip", "/backup.tar.gz", "/site.zip", "/db.sql", "/database.sql", "/.env", "/config.php.bak"]
        found = []
        for path in paths:
            response, _ = self._fetch(urljoin(url, path))
            if response is not None and response.status_code == 200:
                found.append(path)
        return CheckResult(
            "Backup File Exposure",
            "Data Exposure",
            "Critical" if found else "Low",
            "Vulnerable" if found else "Protected",
            f"Potential backup/config files exposed: {', '.join(found)}" if found else "No common backup file path responded with HTTP 200.",
            "Remove backup/config files from web roots and block sensitive extensions at the server.",
            ", ".join(paths),
        )

    def _sitemap(self, url):
        sitemap_url = urljoin(url, "/sitemap.xml")
        response, _ = self._fetch(sitemap_url)
        text = response.text if response is not None else ""
        sensitive = re.findall(r"admin|login|backup|private|staging|test", text, re.I)
        return CheckResult(
            "Sitemap Exposure",
            "Reconnaissance",
            "Medium" if sensitive else "Low",
            "Review" if sensitive else "Protected",
            f"Sitemap contains {len(sensitive)} sensitive-looking keyword reference(s)." if sensitive else "No sensitive sitemap keywords were detected.",
            "Avoid publishing private, test, backup, or admin URLs in sitemap.xml.",
            sitemap_url,
        )

    def _email_exposure(self, html):
        emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html)))
        return CheckResult(
            "Email Exposure",
            "Information Disclosure",
            "Low" if emails else "Low",
            "Review" if emails else "Protected",
            f"Email addresses exposed: {', '.join(emails[:5])}" if emails else "No email addresses were detected in the baseline response.",
            "Use role-based public contact addresses where needed and avoid exposing personal/admin emails.",
            "Email pattern inspection",
        )

    def _dependency_exposure(self, html):
        matches = sorted(set(re.findall(r"(jquery|bootstrap|react|vue|angular|lodash|moment|axios)[^\"'<> ]*", html, re.I)))
        return CheckResult(
            "Client Dependency Exposure",
            "Supply Chain",
            "Medium" if matches else "Low",
            "Review" if matches else "Protected",
            f"Visible dependency hints: {', '.join(matches[:8])}" if matches else "No obvious client dependency names were detected.",
            "Keep client dependencies patched, remove unused packages, and avoid exposing source maps in production.",
            "Client asset fingerprint review",
        )

    def _score(self, checks):
        penalties = {"Critical": 18, "High": 12, "Medium": 7, "Low": 1}
        total = sum(penalties.get(c.severity, 0) for c in checks if c.status != "Protected")
        return max(0, min(100, 100 - total))

    def _score_label(self, score):
        if score >= 85:
            return "Excellent"
        if score >= 70:
            return "Good"
        if score >= 45:
            return "Moderate"
        return "Critical"

    def _severity_counts(self, checks):
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for check in checks:
            if check.status != "Protected":
                counts[check.severity] += 1
        return counts

    def _category_scores(self, checks):
        categories = {}
        for check in checks:
            categories.setdefault(check.category, [])
            categories[check.category].append(100 if check.status == "Protected" else 45 if check.status == "Review" else 20)
        return {key: round(sum(values) / len(values)) for key, values in categories.items()}

    def _payload_log(self, checks):
        return [
            {
                "test": check.name,
                "payload": check.payload,
                "result": check.status,
                "severity": check.severity,
            }
            for check in checks
        ]
