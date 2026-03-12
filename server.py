"""Web Reversing MCP Server - Web reconnaissance, JS/WASM reversing, vuln scanning.

Supports:
- Subdomain enumeration and DNS reconnaissance
- Web technology fingerprinting and crawling
- JavaScript deobfuscation, analysis, WASM reversing
- Vulnerability scanning (nuclei, XSS, SQLi, headers, CORS, SSL)
- Parameter discovery and directory fuzzing
- Smart HTTP client with session management
- Scope management and target tracking

Usage:
    python server.py
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastmcp import FastMCP

from engines import recon, crawler, scanner, deobfuscator, http_client
from utils.formatters import (
    format_subdomains, format_tech_stack, format_ports, format_urls,
    format_params, format_vulns, format_headers_analysis, format_js_analysis,
    format_platform_stats,
)
from utils.scope import ScopeManager
from utils.validation import validate_url

mcp = FastMCP(
    "web-reversing",
    instructions=(
        "Web application reverse engineering and reconnaissance toolkit.\n\n"
        "Tool categories:\n"
        "- Recon: subdomain enum, DNS resolution, HTTP probing, port scanning, URL discovery\n"
        "- Crawling: web spidering, parameter discovery, directory fuzzing\n"
        "- Vuln Scanning: nuclei, XSS, SQLi, header analysis, CORS, SSL/TLS, secret scanning\n"
        "- JS/WASM Reversing: deobfuscation, beautification, static analysis, WASM-to-WAT\n"
        "- HTTP Client: smart requests with sessions, cookies, auth\n"
        "- Scope: target scope management\n\n"
        "Typical workflow:\n"
        "1. Define scope with web_scope_add\n"
        "2. Enumerate subdomains -> web_recon_subdomains\n"
        "3. Probe live hosts -> web_recon_tech_detect\n"
        "4. Crawl and discover -> web_crawl, web_discover_params, web_discover_dirs\n"
        "5. Analyze JavaScript -> web_deob_js, web_analyze_js\n"
        "6. Scan for vulns -> web_scan_nuclei, web_scan_headers, web_scan_cors\n"
    ),
)

# Global scope manager
_scope = ScopeManager()


# ===========================================================================
# RECON TOOLS
# ===========================================================================

@mcp.tool()
async def web_recon_subdomains(domain: str, sources: str = "", timeout: int = 120) -> str:
    """Enumerate subdomains for a domain using subfinder (passive sources).

    Args:
        domain: Target domain (e.g. example.com)
        sources: Comma-separated source list (optional, e.g. "crtsh,hackertarget")
        timeout: Max seconds (default 120)
    """
    try:
        subs = await recon.subdomain_enum(domain, sources=sources, timeout=timeout)
        return format_subdomains(subs, domain)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_recon_tech_detect(targets: str, timeout: int = 120) -> str:
    """Detect web technologies, status codes, and titles using httpx.

    Args:
        targets: Comma or newline-separated URLs/domains to probe
        timeout: Max seconds (default 120)
    """
    try:
        target_list = [t.strip() for t in targets.replace(",", "\n").splitlines() if t.strip()]
        results = await recon.tech_detect(target_list, timeout=timeout)
        return format_tech_stack(results)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_recon_ports(target: str, ports: str = "", top_ports: str = "100", timeout: int = 180) -> str:
    """Scan open ports on a target using naabu.

    Args:
        target: IP or domain to scan
        ports: Specific ports (e.g. "80,443,8080") or empty for top-N
        top_ports: Number of top ports to scan if ports not specified (default "100")
        timeout: Max seconds (default 180)
    """
    try:
        results = await recon.port_scan(target, ports=ports, top_ports=top_ports, timeout=timeout)
        return format_ports(results)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_recon_dns(domains: str, record_types: str = "a,aaaa,cname,mx,ns,txt", timeout: int = 60) -> str:
    """Resolve DNS records for domains using dnsx.

    Args:
        domains: Comma or newline-separated domains
        record_types: Comma-separated record types (default "a,aaaa,cname,mx,ns,txt")
        timeout: Max seconds (default 60)
    """
    try:
        domain_list = [d.strip() for d in domains.replace(",", "\n").splitlines() if d.strip()]
        results = await recon.dns_resolve(domain_list, record_types=record_types, timeout=timeout)
        if not results:
            return "No DNS records found."
        lines = ["## DNS Resolution Results\n"]
        for r in results:
            host = r.get("host", "?")
            lines.append(f"### `{host}`\n")
            for key in ("a", "aaaa", "cname", "mx", "ns", "txt", "soa"):
                vals = r.get(key)
                if vals:
                    if isinstance(vals, list):
                        lines.append(f"- **{key.upper()}:** {', '.join(str(v) for v in vals)}")
                    else:
                        lines.append(f"- **{key.upper()}:** {vals}")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_recon_urls(domain: str, providers: str = "wayback,otx,commoncrawl", timeout: int = 120) -> str:
    """Discover historical URLs for a domain using gau (Wayback, OTX, CommonCrawl).

    Args:
        domain: Target domain
        providers: Comma-separated providers (default "wayback,otx,commoncrawl")
        timeout: Max seconds (default 120)
    """
    try:
        urls = await recon.url_discovery(domain, providers=providers, timeout=timeout)
        return format_urls(urls, source="gau")
    except Exception as e:
        return f"Error: {e}"


# ===========================================================================
# CRAWLING & DISCOVERY TOOLS
# ===========================================================================

@mcp.tool()
async def web_crawl(target: str, depth: int = 3, js_crawl: bool = True, timeout: int = 180) -> str:
    """Crawl a website and discover endpoints using katana.

    Args:
        target: URL to crawl (e.g. https://example.com)
        depth: Crawl depth (default 3)
        js_crawl: Enable JavaScript parsing (default True)
        timeout: Max seconds (default 180)
    """
    try:
        results = await crawler.web_crawl(target, depth=depth, js_crawl=js_crawl, timeout=timeout)
        urls = [r.get("endpoint", r.get("url", "")) for r in results if r.get("endpoint") or r.get("url")]
        return format_urls(urls, source="katana")
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_discover_params(url: str, method: str = "GET", timeout: int = 120) -> str:
    """Discover hidden HTTP parameters using Arjun.

    Args:
        url: Target URL to test
        method: HTTP method (GET, POST, etc.)
        timeout: Max seconds (default 120)
    """
    try:
        results = await crawler.discover_params(url, method=method, timeout=timeout)
        return format_params(results)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_discover_dirs(url: str, wordlist: str = "", extensions: str = "", threads: int = 40, timeout: int = 300) -> str:
    """Brute-force directories and files using ffuf.

    Args:
        url: Target URL (e.g. https://example.com)
        wordlist: Path to wordlist file (uses default if empty)
        extensions: File extensions to append (e.g. "php,html,js")
        threads: Concurrent threads (default 40)
        timeout: Max seconds (default 300)
    """
    try:
        results = await crawler.discover_dirs(url, wordlist=wordlist, extensions=extensions, threads=threads, timeout=timeout)
        if not results:
            return "No directories or files discovered."
        lines = [f"## Directory Discovery ({len(results)} found)\n"]
        lines.append("| Status | Size | URL |")
        lines.append("|--------|------|-----|")
        for r in results:
            status = r.get("status", "?")
            size = r.get("length", r.get("content-length", "?"))
            found_url = r.get("url", r.get("input", {}).get("FUZZ", "?"))
            lines.append(f"| {status} | {size} | `{found_url}` |")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


# ===========================================================================
# VULNERABILITY SCANNING TOOLS
# ===========================================================================

@mcp.tool()
async def web_scan_nuclei(target: str, templates: str = "", severity: str = "", tags: str = "", timeout: int = 300) -> str:
    """Scan for vulnerabilities using nuclei templates.

    Args:
        target: URL to scan
        templates: Specific template IDs/paths (comma-sep, optional)
        severity: Filter by severity (e.g. "critical,high")
        tags: Filter by tags (e.g. "cve,xss,sqli")
        timeout: Max seconds (default 300)
    """
    try:
        findings = await scanner.nuclei_scan(target, templates=templates, severity=severity, tags=tags, timeout=timeout)
        return format_vulns(findings)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_xss(target: str, params: str = "", timeout: int = 180) -> str:
    """Scan for XSS vulnerabilities using dalfox.

    Args:
        target: URL with parameters (e.g. https://example.com/search?q=test)
        params: Additional parameters to test (comma-sep)
        timeout: Max seconds (default 180)
    """
    try:
        results = await scanner.xss_scan(target, params=params, timeout=timeout)
        if not results:
            return "No XSS vulnerabilities found."
        lines = [f"## XSS Scan Results ({len(results)} findings)\n"]
        for r in results:
            lines.append(f"- **Type:** {r.get('type', '?')}")
            lines.append(f"  - URL: `{r.get('data', r.get('url', '?'))}`")
            lines.append(f"  - Payload: `{r.get('payload', '?')}`")
            lines.append(f"  - PoC: `{r.get('poc', '')}`")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_sqli(url: str, params: str = "", level: int = 1, risk: int = 1, timeout: int = 300) -> str:
    """Test for SQL injection using sqlmap (non-interactive mode).

    Args:
        url: Target URL with parameters
        params: Specific parameters to test (comma-sep)
        level: sqlmap level 1-5 (default 1)
        risk: sqlmap risk 1-3 (default 1)
        timeout: Max seconds (default 300)
    """
    try:
        result = await scanner.sqli_scan(url, params=params, level=level, risk=risk, timeout=timeout)
        lines = ["## SQL Injection Scan\n"]
        lines.append(f"- **URL:** `{result['url']}`")
        lines.append(f"- **Vulnerable:** {'YES' if result['vulnerable'] else 'No'}")
        if result["dbms"]:
            lines.append(f"- **DBMS:** {result['dbms']}")
        if result["injections"]:
            lines.append(f"\n### Injections Found ({len(result['injections'])})\n")
            for inj in result["injections"]:
                lines.append(f"- {inj}")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_headers(url: str, timeout: int = 30) -> str:
    """Analyze HTTP security headers of a URL.

    Args:
        url: Target URL to analyze
        timeout: Max seconds (default 30)
    """
    try:
        headers, issues = await scanner.analyze_headers(url, timeout=timeout)
        return format_headers_analysis(headers, issues)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_cors(url: str, timeout: int = 15) -> str:
    """Check for CORS misconfigurations.

    Args:
        url: Target URL to test
        timeout: Max seconds (default 15)
    """
    try:
        result = await scanner.cors_check(url, timeout=timeout)
        lines = ["## CORS Analysis\n"]
        lines.append(f"- **URL:** `{result['url']}`")
        lines.append(f"- **Origin Reflected:** {result['origin_reflected']}")
        lines.append(f"- **Null Allowed:** {result['null_allowed']}")
        lines.append(f"- **Credentials with Origin:** {result['credentials_allowed']}")
        lines.append(f"- **Wildcard (*):** {result['wildcard']}")
        if result["issues"]:
            lines.append(f"\n### Issues ({len(result['issues'])})\n")
            for issue in result["issues"]:
                lines.append(f"- [HIGH] {issue}")
        else:
            lines.append("\nNo CORS issues found.")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_ssl(host: str, port: int = 443, timeout: int = 60) -> str:
    """Check SSL/TLS certificate and configuration.

    Args:
        host: Hostname to check
        port: Port (default 443)
        timeout: Max seconds (default 60)
    """
    try:
        result = await scanner.ssl_check(host, port=port, timeout=timeout)
        lines = ["## SSL/TLS Analysis\n"]
        lines.append(f"- **Host:** `{result['host']}:{result['port']}`")
        cert = result.get("cert_info", {})
        if cert:
            subj = cert.get("subject", {})
            lines.append(f"- **Subject:** {subj.get('commonName', '?')}")
            issuer = cert.get("issuer", {})
            lines.append(f"- **Issuer:** {issuer.get('organizationName', '?')}")
            lines.append(f"- **Protocol:** {cert.get('protocol', '?')}")
            lines.append(f"- **Cipher:** {cert.get('cipher', '?')}")
            lines.append(f"- **Valid Until:** {cert.get('not_after', '?')}")
            san = cert.get("san", [])
            if san:
                lines.append(f"- **SANs:** {', '.join(san[:10])}")
        if result["issues"]:
            lines.append(f"\n### Issues ({len(result['issues'])})\n")
            for issue in result["issues"]:
                lines.append(f"- [HIGH] {issue}")
        else:
            lines.append("\nNo SSL/TLS issues found.")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_scan_secrets(target: str, scan_type: str = "url", timeout: int = 120) -> str:
    """Scan for leaked secrets, API keys, tokens in a target.

    Args:
        target: URL, directory path, or git repo URL
        scan_type: "url" for web page, "git" for repo, "dir" for directory
        timeout: Max seconds (default 120)
    """
    try:
        findings = await scanner.secret_scan(target, scan_type=scan_type, timeout=timeout)
        if not findings:
            return "No secrets found."
        lines = [f"## Secret Scan Results ({len(findings)} findings)\n"]
        for f in findings:
            stype = f.get("type", "unknown")
            value = f.get("value", "?")
            source = f.get("file", "?")
            lines.append(f"- [HIGH] **{stype}** in `{source}`: `{value}`")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


# ===========================================================================
# JS / WASM REVERSING TOOLS
# ===========================================================================

@mcp.tool()
async def web_deob_js(code: str = "", url: str = "", method: str = "webcrack", timeout: int = 60) -> str:
    """Deobfuscate JavaScript code using webcrack or restringer.

    Args:
        code: JS source code (provide code or url)
        url: URL to fetch JS from (provide code or url)
        method: "webcrack" (default, also unpacks bundles) or "restringer"
        timeout: Max seconds (default 60)
    """
    try:
        result = await deobfuscator.deobfuscate_js(code=code, url=url, method=method, timeout=timeout)
        if "error" in result and not result.get("deobfuscated"):
            return f"Error: {result['error']}"
        lines = ["## JS Deobfuscation Result\n"]
        lines.append(f"- **Method:** {result.get('method', '?')}")
        lines.append(f"- **Original size:** {result.get('original_size', 0):,} bytes")
        lines.append(f"- **Deobfuscated size:** {result.get('deobfuscated_size', 0):,} bytes")
        if result.get("error"):
            lines.append(f"- **Warning:** {result['error']}")
        bundles = result.get("bundles", [])
        if bundles:
            lines.append(f"\n### Unpacked Bundles ({len(bundles)} files)\n")
            for b in bundles[:20]:
                lines.append(f"- `{b['path']}` ({b['size']:,} bytes)")
        deob = result.get("deobfuscated", "")
        if deob:
            # Show first 5000 chars
            preview = deob[:5000]
            lines.append(f"\n### Deobfuscated Code (first {min(len(deob), 5000)} chars)\n")
            lines.append(f"```javascript\n{preview}\n```")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_beautify_js(code: str = "", url: str = "") -> str:
    """Beautify/unminify JavaScript code.

    Args:
        code: JS source code (provide code or url)
        url: URL to fetch JS from (provide code or url)
    """
    try:
        if url and not code:
            validate_url(url)
            import httpx
            async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=30) as client:
                resp = await client.get(url)
                code = resp.text
        if not code:
            return "Error: provide either code or url"
        beautified = deobfuscator.beautify_js(code)
        preview = beautified[:8000]
        return f"## Beautified JS ({len(beautified):,} chars)\n\n```javascript\n{preview}\n```"
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_analyze_js(code: str = "", url: str = "", timeout: int = 30) -> str:
    """Static analysis of JavaScript: extract endpoints, secrets, domains, frameworks.

    Args:
        code: JS source code (provide code or url)
        url: URL to fetch JS from (provide code or url)
        timeout: Max seconds (default 30)
    """
    try:
        findings = await deobfuscator.analyze_js(code=code, url=url, timeout=timeout)
        if "error" in findings:
            return f"Error: {findings['error']}"
        return format_js_analysis(findings)
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_wasm_decompile(wasm_path: str = "", wasm_url: str = "", timeout: int = 30) -> str:
    """Convert WASM binary to WAT text format for analysis.

    Args:
        wasm_path: Local path to .wasm file
        wasm_url: URL to download .wasm from
        timeout: Max seconds (default 30)
    """
    try:
        wat = await deobfuscator.wasm_to_wat(wasm_path=wasm_path, wasm_url=wasm_url, timeout=timeout)
        if wat.startswith("Error:"):
            return wat
        preview = wat[:10000]
        return f"## WASM → WAT ({len(wat):,} chars)\n\n```wasm\n{preview}\n```"
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
async def web_wasm_strings(wasm_path: str = "", wasm_url: str = "", min_length: int = 4, timeout: int = 30) -> str:
    """Extract strings from a WASM module.

    Args:
        wasm_path: Local path to .wasm file
        wasm_url: URL to download .wasm from
        min_length: Minimum string length (default 4)
        timeout: Max seconds (default 30)
    """
    try:
        strings = await deobfuscator.wasm_strings(wasm_path=wasm_path, wasm_url=wasm_url, min_length=min_length, timeout=timeout)
        if not strings:
            return "No strings found in WASM module."
        lines = [f"## WASM Strings ({len(strings)} found)\n"]
        for s in strings:
            lines.append(f"- `{s}`")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


# ===========================================================================
# HTTP CLIENT TOOLS
# ===========================================================================

@mcp.tool()
async def web_http_request(method: str, url: str, headers: str = "", body: str = "",
                           follow_redirects: bool = True, timeout: int = 30) -> str:
    """Make an HTTP request and get detailed response info.

    Args:
        method: HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS)
        url: Target URL
        headers: JSON string of custom headers (optional)
        body: Request body string (optional)
        follow_redirects: Follow redirects (default True)
        timeout: Max seconds (default 30)
    """
    try:
        hdrs = None
        if headers:
            try:
                hdrs = __import__("json").loads(headers)
            except Exception:
                hdrs = None
        result = await http_client.quick_request(
            method=method, url=url, headers=hdrs, data=body if body else None,
            follow_redirects=follow_redirects, timeout=timeout,
        )
        lines = ["## HTTP Response\n"]
        lines.append(f"- **{result['method']}** `{result['url']}`")
        lines.append(f"- **Status:** {result['status_code']}")
        lines.append(f"- **Content-Type:** {result['content_type']}")
        lines.append(f"- **Size:** {result['body_size']:,} bytes")
        lines.append(f"- **Time:** {result['elapsed_ms']}ms")
        if result["redirect_history"]:
            lines.append(f"\n### Redirects ({len(result['redirect_history'])})\n")
            for r in result["redirect_history"]:
                lines.append(f"- {r['status']} → `{r['url']}`")
        if result.get("cookies"):
            lines.append(f"\n### Cookies\n")
            for k, v in result["cookies"].items():
                lines.append(f"- `{k}` = `{v}`")
        lines.append(f"\n### Response Headers\n")
        lines.append("| Header | Value |")
        lines.append("|--------|-------|")
        for k, v in list(result["headers"].items())[:30]:
            lines.append(f"| `{k}` | {v[:100]} |")
        body_preview = result["body"][:3000]
        lines.append(f"\n### Body (first {min(len(result['body']), 3000)} chars)\n")
        lines.append(f"```\n{body_preview}\n```")
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


# ===========================================================================
# SCOPE MANAGEMENT TOOLS
# ===========================================================================

@mcp.tool()
def web_scope_add(target: str, scope_type: str = "domain", wildcard: bool = True) -> str:
    """Add a target to the in-scope list.

    Args:
        target: Domain, IP/CIDR, or URL to add
        scope_type: "domain", "ip", or "url"
        wildcard: For domains, include all subdomains (default True)
    """
    if scope_type == "domain":
        _scope.add_domain(target, wildcard=wildcard)
    elif scope_type == "ip":
        _scope.add_ip(target)
    elif scope_type == "url":
        _scope.add_url(target)
    else:
        return f"Unknown scope type: {scope_type}"
    return f"Added `{target}` to scope ({scope_type}).\n\n{_scope.summary()}"


@mcp.tool()
def web_scope_exclude(target: str) -> str:
    """Exclude a target from scope.

    Args:
        target: Domain, IP, or URL to exclude
    """
    _scope.exclude(target)
    return f"Excluded `{target}` from scope.\n\n{_scope.summary()}"


@mcp.tool()
def web_scope_check(target: str) -> str:
    """Check if a target is in scope.

    Args:
        target: URL, domain, or IP to check
    """
    in_scope = _scope.is_in_scope(target)
    status = "IN SCOPE" if in_scope else "OUT OF SCOPE"
    return f"`{target}` is **{status}**.\n\n{_scope.summary()}"


@mcp.tool()
def web_scope_show() -> str:
    """Show current scope configuration."""
    summary = _scope.summary()
    return summary if summary else "Scope is empty. Use web_scope_add to define targets."


# ===========================================================================
# Entry point
# ===========================================================================

if __name__ == "__main__":
    mcp.run()
