import json
import re
import httpx
from engines.recon import run_tool, parse_jsonl
from utils.validation import validate_url

# TODO: Integrate ScopeManager checks before running scans against targets.
# All scan functions should verify the target is in scope before proceeding.


async def nuclei_scan(target: str, templates: str = "", severity: str = "", tags: str = "", timeout: int = 300) -> list[dict]:
    """Run nuclei vulnerability scanner.
    Args:
        target: URL or file with targets
        templates: Specific template IDs or paths (comma-sep)
        severity: Filter by severity (critical,high,medium,low,info)
        tags: Filter by tags (cve,xss,sqli,etc)
        timeout: Max seconds
    Returns: List of finding dicts with keys: template, severity, url, matched, info
    """
    validate_url(target)
    args = ["-u", target, "-json", "-silent"]
    if templates:
        args.extend(["-t", templates])
    if severity:
        args.extend(["-severity", severity])
    if tags:
        args.extend(["-tags", tags])
    stdout, stderr, rc = await run_tool("nuclei", args, timeout=timeout)
    results = parse_jsonl(stdout)
    # Normalize nuclei output to our standard format
    findings = []
    for r in results:
        info = r.get("info", {})
        findings.append({
            "template": r.get("template-id", r.get("template", "")),
            "severity": info.get("severity", r.get("severity", "info")),
            "url": r.get("matched-at", r.get("host", "")),
            "matched": r.get("matcher-name", ""),
            "info": {
                "name": info.get("name", ""),
                "description": info.get("description", ""),
                "reference": info.get("reference", []),
                "remediation": info.get("remediation", ""),
                "tags": info.get("tags", []),
            },
            "curl_command": r.get("curl-command", ""),
            "extracted_results": r.get("extracted-results", []),
        })
    return findings


async def xss_scan(target: str, params: str = "", timeout: int = 180) -> list[dict]:
    """Run dalfox XSS scanner.
    Args:
        target: URL to test (can include params like ?q=test)
        params: Additional parameters to test (comma-sep)
        timeout: Max seconds
    Returns: List of XSS finding dicts
    """
    validate_url(target)
    args = ["url", target, "--silence", "--format", "json"]
    if params:
        for p in params.split(","):
            args.extend(["-p", p.strip()])
    stdout, stderr, rc = await run_tool("dalfox", args, timeout=timeout)
    return parse_jsonl(stdout)


async def sqli_scan(url: str, params: str = "", level: int = 1, risk: int = 1, timeout: int = 300) -> dict:
    """Run sqlmap in non-interactive mode.
    Args:
        url: Target URL with parameters
        params: Specific parameters to test
        level: sqlmap level (1-5)
        risk: sqlmap risk (1-3)
        timeout: Max seconds
    Returns: Dict with scan results
    """
    validate_url(url)
    import tempfile
    import shutil
    output_dir = tempfile.mkdtemp(prefix="sqlmap_")
    try:
        args = ["-u", url, "--batch", f"--output-dir={output_dir}", "--level", str(level), "--risk", str(risk), "--forms", "--random-agent"]
        if params:
            args.extend(["-p", params])
        stdout, stderr, rc = await run_tool("sqlmap", args, timeout=timeout)
        # Parse sqlmap text output for findings
        findings = {
            "url": url,
            "vulnerable": False,
            "injections": [],
            "dbms": "",
            "raw_output": stdout[-2000:] if len(stdout) > 2000 else stdout,
        }
        if "is vulnerable" in stdout.lower() or "injectable" in stdout.lower():
            findings["vulnerable"] = True
        # Extract DBMS
        dbms_match = re.search(r"back-end DBMS:\s*(.+)", stdout)
        if dbms_match:
            findings["dbms"] = dbms_match.group(1).strip()
        # Extract injection types
        for line in stdout.splitlines():
            if "Type:" in line and "payload:" in line.lower():
                findings["injections"].append(line.strip())
        return findings
    finally:
        shutil.rmtree(output_dir, ignore_errors=True)


async def analyze_headers(url: str, timeout: int = 30) -> tuple[dict, list[str]]:
    """Analyze HTTP security headers of a URL.
    Returns: (headers_dict, issues_list)
    """
    validate_url(url)
    SECURITY_HEADERS = {
        "strict-transport-security": "Missing HSTS header — site may be vulnerable to protocol downgrade attacks",
        "content-security-policy": "Missing Content-Security-Policy — site may be vulnerable to XSS",
        "x-content-type-options": "Missing X-Content-Type-Options — browser may MIME-sniff responses",
        "x-frame-options": "Missing X-Frame-Options — site may be vulnerable to clickjacking",
        "x-xss-protection": "Missing X-XSS-Protection header (legacy but still useful for older browsers)",
        "referrer-policy": "Missing Referrer-Policy — referrer information may leak to third parties",
        "permissions-policy": "Missing Permissions-Policy — browser features not restricted",
        "cross-origin-opener-policy": "Missing Cross-Origin-Opener-Policy (COOP)",
        "cross-origin-resource-policy": "Missing Cross-Origin-Resource-Policy (CORP)",
        "cross-origin-embedder-policy": "Missing Cross-Origin-Embedder-Policy (COEP)",
    }
    INSECURE_VALUES = {
        "content-security-policy": ["unsafe-inline", "unsafe-eval", "*"],
        "x-frame-options": ["allowall"],
        "strict-transport-security": [],  # check max-age
        "access-control-allow-origin": ["*"],
    }

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=timeout) as client:
        resp = await client.get(url)

    headers = dict(resp.headers)
    issues = []

    # Check for missing security headers
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for header, issue_msg in SECURITY_HEADERS.items():
        if header not in lower_headers:
            issues.append(issue_msg)

    # Check for insecure values
    for header, bad_values in INSECURE_VALUES.items():
        if header in lower_headers:
            value = lower_headers[header].lower()
            for bad in bad_values:
                if bad in value:
                    issues.append(f"Insecure value in {header}: contains '{bad}'")

    # Check HSTS max-age
    if "strict-transport-security" in lower_headers:
        hsts = lower_headers["strict-transport-security"]
        age_match = re.search(r"max-age=(\d+)", hsts)
        if age_match and int(age_match.group(1)) < 31536000:
            issues.append(f"HSTS max-age is {age_match.group(1)} (recommended: >= 31536000)")

    # Check for information disclosure headers
    info_headers = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]
    for h in info_headers:
        if h in lower_headers:
            issues.append(f"Information disclosure: {h}: {lower_headers[h]}")

    # Check cookies for security flags
    set_cookies = [v for k, v in resp.headers.multi_items() if k.lower() == "set-cookie"]
    for cookie in set_cookies:
        cookie_lower = cookie.lower()
        if "secure" not in cookie_lower:
            name = cookie.split("=")[0].strip()
            issues.append(f"Cookie '{name}' missing Secure flag")
        if "httponly" not in cookie_lower:
            name = cookie.split("=")[0].strip()
            issues.append(f"Cookie '{name}' missing HttpOnly flag")
        if "samesite" not in cookie_lower:
            name = cookie.split("=")[0].strip()
            issues.append(f"Cookie '{name}' missing SameSite attribute")

    return headers, issues


async def cors_check(url: str, timeout: int = 15) -> dict:
    """Check for CORS misconfiguration.
    Returns dict with origin_reflected, null_allowed, credentials_allowed, wildcard, issues.
    """
    validate_url(url)
    result = {
        "url": url,
        "origin_reflected": False,
        "null_allowed": False,
        "credentials_allowed": False,
        "wildcard": False,
        "issues": [],
    }
    test_origins = [
        "https://evil.com",
        "null",
        "https://attacker.example.com",
    ]

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=timeout) as client:
        for origin in test_origins:
            try:
                resp = await client.get(url, headers={"Origin": origin})
                acao = resp.headers.get("access-control-allow-origin", "")
                acac = resp.headers.get("access-control-allow-credentials", "")

                if acao == "*":
                    result["wildcard"] = True
                    result["issues"].append("CORS allows wildcard origin (*)")
                if acao == origin and origin != "null":
                    result["origin_reflected"] = True
                    result["issues"].append(f"CORS reflects arbitrary origin: {origin}")
                if acao == "null":
                    result["null_allowed"] = True
                    result["issues"].append("CORS allows null origin")
                if acac.lower() == "true":
                    result["credentials_allowed"] = True
                    if acao == origin:
                        result["issues"].append(f"CORS reflects origin WITH credentials — critical misconfiguration")
            except Exception:
                continue

    # Deduplicate
    result["issues"] = list(dict.fromkeys(result["issues"]))
    return result


async def ssl_check(host: str, port: int = 443, timeout: int = 60) -> dict:
    """Basic SSL/TLS check using Python ssl module.
    Returns dict with certificate info and issues.
    """
    import ssl
    import socket
    from datetime import datetime, timezone

    result = {"host": host, "port": port, "issues": [], "cert_info": {}}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["cert_info"] = {
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "version": cert.get("version"),
                    "serial": cert.get("serialNumber"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": [x[1] for x in cert.get("subjectAltName", ())],
                    "protocol": ssock.version(),
                    "cipher": ssock.cipher(),
                }
                # Check expiry
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (not_after - datetime.now(timezone.utc)).days
                if days_left < 0:
                    result["issues"].append(f"Certificate EXPIRED {abs(days_left)} days ago")
                elif days_left < 30:
                    result["issues"].append(f"Certificate expires in {days_left} days")

                # Check protocol version
                proto = ssock.version()
                if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    result["issues"].append(f"Outdated protocol: {proto}")
    except ssl.SSLCertVerificationError as e:
        result["issues"].append(f"Certificate verification failed: {e}")
    except Exception as e:
        result["issues"].append(f"Connection error: {e}")

    return result


async def secret_scan(target: str, scan_type: str = "url", timeout: int = 120) -> list[dict]:
    """Scan for leaked secrets using trufflehog or regex patterns.
    Args:
        target: URL, directory path, or git repo URL
        scan_type: "url" for web page, "git" for repo, "dir" for directory
    """
    # Try trufflehog first
    if scan_type == "git":
        args = ["git", target, "--json", "--no-update"]
    elif scan_type == "dir":
        args = ["filesystem", target, "--json", "--no-update"]
    else:
        # For URLs we'll use custom regex scanning
        return await _regex_secret_scan(target, timeout)

    try:
        stdout, stderr, rc = await run_tool("trufflehog", args, timeout=timeout)
        return parse_jsonl(stdout)
    except FileNotFoundError:
        # Fall back to regex scanning
        return await _regex_secret_scan(target, timeout)


async def _regex_secret_scan(url: str, timeout: int = 30) -> list[dict]:
    """Scan a URL's content for secrets using regex patterns."""
    validate_url(url)
    SECRET_PATTERNS = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})",
        "Google API Key": r"AIza[0-9A-Za-z_-]{35}",
        "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,255}",
        "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,250}",
        "JWT Token": r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
        "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "Generic API Key": r"(?i)(?:api[_-]?key|apikey|api_secret)\s*[:=]\s*['\"]?([A-Za-z0-9_-]{20,})",
        "Generic Secret": r"(?i)(?:secret|password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]{8,})",
        "Bearer Token": r"(?i)bearer\s+[a-zA-Z0-9_\-\.]+",
        "Stripe Key": r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}",
        "Mailgun Key": r"key-[0-9a-zA-Z]{32}",
        "Firebase URL": r"https://[a-z0-9-]+\.firebaseio\.com",
        "Heroku API Key": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    }

    findings = []
    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=timeout) as client:
            resp = await client.get(url)
            content = resp.text
    except Exception as e:
        return [{"type": "error", "value": str(e), "file": url}]

    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in matches:
            val = match if isinstance(match, str) else match[0] if match else ""
            if len(val) > 4:  # Skip very short matches
                findings.append({
                    "type": secret_type,
                    "value": val[:80] + "..." if len(val) > 80 else val,
                    "file": url,
                })

    return findings
