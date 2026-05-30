class SecurityAdvisor:
    """Rule-based advisor that explains scan findings in plain language."""

    SEVERITY_WEIGHT = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

    FIXES = {
        "SQL Injection Detection": "Use prepared statements such as cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,)).",
        "Cross-Site Scripting (XSS) Detection": "Encode output with template auto-escaping and add Content-Security-Policy: default-src 'self'.",
        "CSRF Detection": "Add a hidden CSRF token to each form and validate it on every state-changing request.",
        "Security Header Analysis": "Set headers in your web server or Flask after_request hook before responses leave the app.",
        "SSL/TLS Security Check": "Install a valid TLS certificate, force HTTPS redirects, and deploy HSTS.",
        "Clickjacking Detection": "Set Content-Security-Policy: frame-ancestors 'none' or X-Frame-Options: DENY.",
        "Directory Traversal Check": "Resolve file paths against an allowlisted base directory and reject dot-dot traversal.",
        "Sensitive Information Exposure Check": "Move secrets to environment variables and rotate any credential that reached the browser.",
        "Robots.txt Analysis": "Do not rely on robots.txt for access control; protect sensitive paths with authentication.",
        "Admin Page Detection": "Require MFA, rate limit login attempts, and restrict admin routes where possible.",
    }

    CONCEPTS = {
        "sql": "SQL injection happens when user input is treated as database query logic. Attackers may bypass login, read records, or alter data. The durable fix is parameterized queries, strict validation, and generic database errors.",
        "xss": "XSS lets attacker-controlled JavaScript run in another user's browser. It can steal sessions, deface pages, or perform actions as the victim. Encode output, sanitize rich content, and add a strict Content-Security-Policy.",
        "csrf": "CSRF tricks a logged-in browser into sending an unwanted request. Protect state-changing actions with CSRF tokens, SameSite cookies, and server-side token validation.",
        "ssl": "SSL/TLS protects traffic between the browser and server. Use HTTPS everywhere, redirect HTTP to HTTPS, keep certificates valid, and add HSTS after confirming HTTPS is stable.",
        "tls": "TLS protects traffic between the browser and server. Use HTTPS everywhere, redirect HTTP to HTTPS, keep certificates valid, and add HSTS after confirming HTTPS is stable.",
        "header": "Security headers activate browser protections. CSP reduces script injection impact, HSTS enforces HTTPS, X-Content-Type-Options blocks MIME sniffing, and frame controls prevent clickjacking.",
        "clickjacking": "Clickjacking hides a real site inside a malicious frame so users click something they did not intend. Use CSP frame-ancestors or X-Frame-Options.",
        "robots": "robots.txt is public and should not contain sensitive paths. It guides crawlers, but it is not access control.",
        "admin": "Admin page exposure increases reconnaissance risk. Use strong authentication, MFA, rate limits, logging, and route access controls.",
        "traversal": "Directory traversal uses path tricks like ../ to access files outside the intended directory. Normalize paths and allowlist accessible files.",
        "sensitive": "Sensitive information exposure means secrets, tokens, passwords, or internal details are visible to users. Remove the data, rotate leaked secrets, and store secrets server-side.",
        "owasp": "OWASP is a security community best known for the OWASP Top 10, a practical list of common web application risks such as broken access control, injection, cryptographic failures, and security misconfiguration.",
        "vulnerability": "A vulnerability is a weakness that can be abused to harm confidentiality, integrity, or availability. Good triage looks at severity, exploitability, business impact, and how easy the fix is.",
        "severity": "Severity ranks how much damage a finding could cause. Critical and High issues should be fixed first, then Medium issues, then Low hardening items.",
        "remediation": "Remediation means fixing the root cause, not only hiding the symptom. A good remediation includes code or configuration changes, validation, logging, and a follow-up scan.",
        "authentication": "Authentication verifies who a user is. Strong authentication uses secure password storage, MFA, session protection, rate limits, and clear lockout or monitoring rules.",
        "authorization": "Authorization decides what an authenticated user may access. Enforce it server-side on every sensitive route and object, not only in the UI.",
        "encryption": "Encryption protects data from being read by unauthorized parties. Use TLS for data in transit and managed encryption for sensitive data at rest.",
        "rate limit": "Rate limiting slows repeated requests so attackers cannot easily brute-force logins, enumerate records, or abuse expensive endpoints.",
        "cookie": "Secure cookies should use HttpOnly, Secure, and SameSite attributes. Session cookies should be rotated after login and invalidated after logout.",
        "session": "Session security protects logged-in users. Use HttpOnly Secure cookies, SameSite controls, short idle timeouts, CSRF protection, and session rotation after authentication.",
        "csp": "Content-Security-Policy controls which scripts, styles, frames, and connections a browser may load. It is one of the strongest defenses against XSS impact.",
        "hsts": "HSTS tells browsers to only use HTTPS for your site after the first trusted visit. Enable it only after HTTPS is stable across the whole domain.",
        "cors": "CORS controls which origins can read browser responses. Avoid wildcard origins for authenticated APIs and validate allowed origins explicitly.",
        "api": "API security starts with authentication, authorization, schema validation, rate limits, careful error messages, logging, and least-privilege tokens.",
        "backup": "Backups should be encrypted, access-controlled, tested regularly, and stored away from the main production environment.",
        "logging": "Security logs should capture authentication events, authorization failures, admin actions, suspicious payloads, and scan results without storing secrets.",
    }

    CHECK_ALIASES = {
        "sql": "SQL Injection Detection",
        "injection": "SQL Injection Detection",
        "xss": "Cross-Site Scripting (XSS) Detection",
        "cross site": "Cross-Site Scripting (XSS) Detection",
        "csrf": "CSRF Detection",
        "header": "Security Header Analysis",
        "headers": "Security Header Analysis",
        "ssl": "SSL/TLS Security Check",
        "tls": "SSL/TLS Security Check",
        "clickjacking": "Clickjacking Detection",
        "frame": "Clickjacking Detection",
        "traversal": "Directory Traversal Check",
        "directory": "Directory Traversal Check",
        "sensitive": "Sensitive Information Exposure Check",
        "secret": "Sensitive Information Exposure Check",
        "robots": "Robots.txt Analysis",
        "admin": "Admin Page Detection",
    }

    SMALL_TALK = {
        "hello": "Hello. I am ready to help with your latest GuardNet scan, vulnerability fixes, payloads, reports, and web security questions.",
        "hi": "Hi. Ask me what to fix first, why the score changed, how to patch a vulnerability, or what a security term means.",
        "hey": "Hey. I can review the latest scan and explain risks, fixes, payloads, or security concepts.",
        "thanks": "You are welcome. Keep scanning after each meaningful code or server configuration change.",
        "thank you": "You are welcome. A good next step is to fix the highest-severity finding and run GuardNet again.",
        "who are you": "I am GuardNet AI Assistant, a local security advisor that explains scan results, risks, and remediation steps.",
        "what can you do": "I can explain vulnerabilities, prioritize findings, summarize the latest scan, list payloads, suggest fixes, explain reports, and answer general web security questions.",
        "help": "Try asking: What should I fix first? Explain this score. How do I fix security headers? Which payloads were used? What does CSRF mean?",
    }

    HOW_TO_GUIDES = {
        "secure website": "A strong baseline is: force HTTPS, add security headers, validate input, encode output, use CSRF tokens, protect admin routes with MFA, patch dependencies, rate-limit login/API endpoints, and monitor logs.",
        "improve score": "To improve the score, fix the highest-severity open finding first, then add missing security headers, enforce HTTPS/HSTS, protect admin pages, remove exposed secrets, and rescan.",
        "before production": "Before production, verify HTTPS, security headers, authentication, authorization, logging, backups, dependency patches, error handling, rate limits, and a fresh GuardNet scan report.",
        "checklist": "Security checklist:\n1. Enforce HTTPS and HSTS.\n2. Add CSP and frame protections.\n3. Use parameterized queries.\n4. Encode output to prevent XSS.\n5. Add CSRF tokens.\n6. Protect admin routes.\n7. Remove secrets from client responses.\n8. Patch dependencies.\n9. Enable logging and alerts.\n10. Run a follow-up scan.",
        "developer": "For developers: validate input at boundaries, use framework escaping, avoid raw SQL strings, store secrets outside source code, keep dependencies patched, and add tests for auth and access control.",
        "admin": "For administrators: enforce MFA, restrict admin routes, rotate credentials, review logs, keep TLS certificates valid, and avoid exposing management panels publicly.",
    }

    def recommendations(self, results):
        items = []
        for check in results.get("checks", []):
            if check["status"] != "Protected":
                items.append(
                    {
                        "title": check["name"],
                        "risk": check["detail"],
                        "remediation": check["recommendation"],
                        "example": self.FIXES.get(check["name"], "Apply secure defaults and verify the fix with a follow-up scan."),
                        "severity": check["severity"],
                    }
                )
        return items or [
            {
                "title": "Strong Baseline",
                "risk": "No major issues were detected in this scan.",
                "remediation": "Keep dependencies patched and schedule recurring scans.",
                "example": "Automate scans after each deployment.",
                "severity": "Low",
            }
        ]

    def answer(self, question, results=None):
        text = (question or "").lower()
        original = (question or "").strip()
        context = results or {}
        checks = context.get("checks", [])
        open_findings = self._open_findings(checks)
        protected = [check for check in checks if check.get("status") == "Protected"]

        if not text.strip():
            return "Ask a question like: What is the highest risk? How do I fix XSS? Which payloads were used? Why is the score low?"

        small_talk = self._small_talk_answer(text)
        if small_talk:
            return small_talk

        if any(word in text for word in ["summary", "summarize", "overview", "result", "scan result"]):
            return self._scan_overview(context, open_findings, protected)

        if any(word in text for word in ["why", "reason"]) and any(word in text for word in ["low", "bad", "moderate", "critical"]):
            return self._why_score_answer(context, open_findings)

        if "score" in text:
            return self._score_answer(context, open_findings)

        if any(word in text for word in ["highest", "top", "priority", "first", "critical", "dangerous", "risk"]):
            return self._priority_answer(open_findings)

        if any(word in text for word in ["compare", "difference", "vs", "versus"]):
            return self._comparison_answer(text)

        if any(word in text for word in ["payload", "attack", "simulate", "test used"]):
            return self._payload_answer(context)

        if any(word in text for word in ["failed", "fail", "vulnerable", "weak", "issue", "issues", "problem"]):
            return self._failed_answer(open_findings)

        if any(word in text for word in ["protected", "passed", "safe", "good"]):
            return self._protected_answer(protected)

        if any(word in text for word in ["report", "pdf", "download"]):
            return "Open the Reports page or use the Generate PDF button on the result page. The report includes the target, score, findings, severity, status, payload evidence, and remediation guidance."

        matched_check = self._match_check(text, checks)
        if matched_check and any(word in text for word in ["fix", "solve", "patch", "remediate", "recommend", "how"]):
            return self._fix_answer(matched_check)

        if matched_check:
            return self._finding_answer(matched_check)

        guide = self._how_to_answer(text)
        if guide:
            return guide

        for keyword, explanation in self.CONCEPTS.items():
            if keyword in text:
                return explanation

        if any(word in text for word in ["fix", "secure", "protect", "prevent", "mitigate"]):
            return self._generic_fix_answer(original, open_findings)

        if open_findings:
            return self._adaptive_fallback(original, context, open_findings)
        return self._no_findings_fallback(original)

    def _open_findings(self, checks):
        findings = [check for check in checks if check.get("status") != "Protected"]
        return sorted(
            findings,
            key=lambda item: self.SEVERITY_WEIGHT.get(item.get("severity"), 0),
            reverse=True,
        )

    def _match_check(self, text, checks):
        for alias, check_name in self.CHECK_ALIASES.items():
            if alias in text:
                for check in checks:
                    if check.get("name") == check_name:
                        return check
                return {"name": check_name, "severity": "Unknown", "status": "Not scanned", "detail": self.CONCEPTS.get(alias, ""), "recommendation": self.FIXES.get(check_name, "")}
        return None

    def _small_talk_answer(self, text):
        normalized = text.strip(" ?.!")
        for phrase, reply in self.SMALL_TALK.items():
            if normalized == phrase or normalized.startswith(phrase + " "):
                return reply
        return None

    def _score_answer(self, context, open_findings):
        score = context.get("score", "not available")
        status = context.get("status", "Unknown")
        if not open_findings:
            return f"The latest security score is {score}/100, marked {status}. No open findings were detected, so the next step is recurring scans after deployments."
        top = open_findings[0]
        return f"The latest security score is {score}/100, marked {status}. The score is mainly affected by {len(open_findings)} open finding(s); the top one is {top['name']} with {top['severity']} severity. Recommended next step: {top['recommendation']}"

    def _priority_answer(self, open_findings):
        if not open_findings:
            return "There are no open findings in the latest scan. Keep monitoring headers, TLS, dependencies, and authentication changes after each release."
        top_items = open_findings[:3]
        lines = []
        for index, item in enumerate(top_items, start=1):
            lines.append(f"{index}. {item['name']} [{item['severity']}] - {item['detail']} Fix: {item['recommendation']}")
        return "Prioritize these findings:\n" + "\n".join(lines)

    def _failed_answer(self, open_findings):
        if not open_findings:
            return "No vulnerable or review-status findings are open in the latest scan. You can still harden the site with stronger headers, dependency updates, and recurring scans."
        lines = [f"- {item['name']} [{item['severity']}]: {item['status']} - {item['detail']}" for item in open_findings]
        return "These findings need attention:\n" + "\n".join(lines)

    def _payload_answer(self, context):
        payloads = context.get("payloads", [])
        if not payloads:
            return "No payload log is available for the latest scan."
        examples = payloads[:5]
        lines = [f"{item['test']}: {item['payload']} -> {item['result']}" for item in examples]
        return "GuardNet logged these test attempts:\n" + "\n".join(lines)

    def _protected_answer(self, protected):
        if not protected:
            return "The latest scan did not mark any checks as fully protected. Start with the highest-severity open findings first."
        names = ", ".join(check["name"] for check in protected[:5])
        return f"These checks passed or were marked protected: {names}. Keep them in place and retest after configuration or deployment changes."

    def _fix_answer(self, check):
        example = self.FIXES.get(check.get("name"), "Apply secure defaults, validate the change, then run GuardNet again.")
        return f"To fix {check.get('name')}: {check.get('recommendation')} Example: {example}"

    def _finding_answer(self, check):
        return f"{check.get('name')} is marked {check.get('status')} with {check.get('severity')} severity. Finding detail: {check.get('detail')} Recommendation: {check.get('recommendation')}"

    def _scan_overview(self, context, open_findings, protected):
        target = context.get("target_url", "the latest target")
        score = context.get("score", "not available")
        status = context.get("status", "Unknown")
        if open_findings:
            top = open_findings[0]
            return (
                f"Scan overview for {target}: score {score}/100, status {status}. "
                f"{len(open_findings)} finding(s) need attention and {len(protected)} check(s) are protected. "
                f"The top priority is {top['name']} [{top['severity']}]. Fix: {top['recommendation']}"
            )
        return f"Scan overview for {target}: score {score}/100, status {status}. No open findings were detected; keep monitoring after deployments."

    def _why_score_answer(self, context, open_findings):
        score = context.get("score", "not available")
        if not open_findings:
            return f"The score is {score}/100 and no open findings are currently lowering it. Keep an eye on TLS, headers, and admin exposure after changes."
        reasons = [f"{item['name']} ({item['severity']})" for item in open_findings[:3]]
        return f"The score is {score}/100 because GuardNet found open risk signals: {', '.join(reasons)}. Fix the highest-severity items first, then rescan to confirm the score improves."

    def _comparison_answer(self, text):
        pairs = [
            (("xss", "csrf"), "XSS runs attacker-controlled code in a user's browser; CSRF sends unwanted actions from a logged-in user's browser. XSS is fixed with output encoding, sanitization, and CSP. CSRF is fixed with CSRF tokens and SameSite cookies."),
            (("authentication", "authorization"), "Authentication proves who the user is. Authorization decides what that user is allowed to access. A user can be authenticated but still not authorized for admin data."),
            (("http", "https"), "HTTP sends traffic without transport encryption. HTTPS uses TLS so traffic is encrypted and server identity can be verified."),
            (("csp", "cors"), "CSP controls what resources a browser may load on your page. CORS controls which other origins may read responses from your server."),
            (("critical", "high"), "Critical usually means severe impact and easier exploitation or broad exposure. High is still serious, but may need more conditions or have a narrower impact."),
        ]
        for terms, answer in pairs:
            if all(term in text for term in terms):
                return answer
        return "A useful comparison depends on the two items. For example, ask: XSS vs CSRF, authentication vs authorization, CSP vs CORS, or HTTP vs HTTPS."

    def _how_to_answer(self, text):
        for phrase, guide in self.HOW_TO_GUIDES.items():
            if phrase in text:
                return guide
        if "how" in text and "scan" in text:
            return "Go to the Scanner page, enter a permitted target URL, click Scan, wait for the progress indicators, then open the Results page for score, findings, payloads, charts, and PDF generation."
        if "how" in text and "test" in text:
            return "Use intentionally vulnerable demo sites or your own application. Start with a scan, review High and Critical findings, apply fixes, then scan again to confirm improvement."
        return None

    def _generic_fix_answer(self, question, open_findings):
        if open_findings:
            top = open_findings[0]
            return (
                f"For this scan, start with {top['name']} because it is {top['severity']}. "
                f"Recommended fix: {top['recommendation']} After applying the fix, run GuardNet again and compare the score."
            )
        return (
            "General secure fix approach: identify the affected feature, patch the root cause, add a regression test, deploy the change, "
            "review logs for past abuse, and scan again to verify the issue is gone."
        )

    def _adaptive_fallback(self, question, context, open_findings):
        top = open_findings[0]
        return (
            f"I can help with that. Based on the latest scan, the most relevant action is {top['name']} [{top['severity']}]. "
            f"{top['detail']} Recommended fix: {top['recommendation']}\n\n"
            "You can also ask me to explain a term, list vulnerable checks, show payloads, improve the score, or create a remediation plan."
        )

    def _no_findings_fallback(self, question):
        return (
            "I can help with general web security questions and GuardNet usage. Try asking about SQL injection, XSS, CSRF, TLS, headers, cookies, sessions, CORS, CSP, OWASP, PDF reports, or how to secure a website."
        )

    def _summary_answer(self, context, open_findings):
        counts = context.get("severity_counts", {})
        top = open_findings[0]
        return (
            f"The latest scan found {len(open_findings)} item(s) needing attention: "
            f"{counts.get('Critical', 0)} critical, {counts.get('High', 0)} high, "
            f"{counts.get('Medium', 0)} medium, and {counts.get('Low', 0)} low. "
            f"Start with {top['name']} because it is {top['severity']}. {top['recommendation']}"
        )
