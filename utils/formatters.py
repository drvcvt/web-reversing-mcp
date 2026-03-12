"""Output formatting helpers for web-reversing MCP tools.

All formatters return markdown-formatted strings suitable for display
in Claude Code or any markdown-aware client.
"""

from __future__ import annotations


def _severity_badge(severity: str) -> str:
    """Return a bracketed severity tag in uppercase."""
    s = severity.strip().upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return f"[{s}]"
    return f"[{s}]" if s else "[UNKNOWN]"


# ---------------------------------------------------------------------------
# Subdomain enumeration
# ---------------------------------------------------------------------------

def format_subdomains(subdomains: list[str], domain: str) -> str:
    """Format subdomain list as a markdown table with count.

    Parameters
    ----------
    subdomains : list[str]
        Discovered subdomains (e.g. ["api.example.com", "www.example.com"]).
    domain : str
        The root domain that was enumerated.
    """
    if not subdomains:
        return f"No subdomains found for `{domain}`."

    sorted_subs = sorted(set(subdomains))
    lines: list[str] = []
    lines.append(f"## Subdomains for `{domain}` ({len(sorted_subs)} found)\n")
    lines.append("| # | Subdomain |")
    lines.append("|---|-----------|")
    for idx, sub in enumerate(sorted_subs, 1):
        lines.append(f"| {idx} | `{sub}` |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Technology detection
# ---------------------------------------------------------------------------

def format_tech_stack(techs: list[dict]) -> str:
    """Format technology detection results as a markdown table.

    Parameters
    ----------
    techs : list[dict]
        Each entry: {"url": str, "tech": list[str], "status": int, "title": str}
    """
    if not techs:
        return "No technology data collected."

    lines: list[str] = []
    lines.append(f"## Technology Stack ({len(techs)} targets scanned)\n")
    lines.append("| URL | Status | Title | Technologies |")
    lines.append("|-----|--------|-------|--------------|")
    for entry in techs:
        url = entry.get("url", "")
        status = entry.get("status", "?")
        title = entry.get("title", "").replace("|", "\\|")
        tech_list = entry.get("tech", [])
        tech_str = ", ".join(tech_list) if tech_list else "-"
        lines.append(f"| `{url}` | {status} | {title} | {tech_str} |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------

def format_ports(ports: list[dict]) -> str:
    """Format port scan results as a markdown table.

    Parameters
    ----------
    ports : list[dict]
        Each entry: {"host": str, "port": int, "protocol": str}
        May also include optional keys: "service", "version", "state".
    """
    if not ports:
        return "No open ports found."

    # Group by host for readability
    by_host: dict[str, list[dict]] = {}
    for p in ports:
        host = p.get("host", "unknown")
        by_host.setdefault(host, []).append(p)

    lines: list[str] = []
    total = len(ports)
    lines.append(f"## Open Ports ({total} found)\n")

    for host, host_ports in sorted(by_host.items()):
        lines.append(f"### `{host}`\n")
        lines.append("| Port | Protocol | Service | Version |")
        lines.append("|------|----------|---------|---------|")
        for p in sorted(host_ports, key=lambda x: x.get("port", 0)):
            port = p.get("port", "?")
            proto = p.get("protocol", "tcp")
            service = p.get("service", "-")
            version = p.get("version", "-")
            lines.append(f"| {port} | {proto} | {service} | {version} |")
        lines.append("")

    return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# URL collection
# ---------------------------------------------------------------------------

def format_urls(urls: list[str], source: str = "") -> str:
    """Format URL list with count and optional source label.

    Parameters
    ----------
    urls : list[str]
        Collected URLs.
    source : str
        Optional label for the data source (e.g. "waybackurls", "katana").
    """
    if not urls:
        label = f" from {source}" if source else ""
        return f"No URLs collected{label}."

    unique = sorted(set(urls))
    source_label = f" (source: {source})" if source else ""
    lines: list[str] = []
    lines.append(f"## Collected URLs{source_label} ({len(unique)} unique)\n")
    for url in unique:
        lines.append(f"- `{url}`")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Parameter discovery
# ---------------------------------------------------------------------------

def format_params(params: dict) -> str:
    """Format discovered parameters.

    Parameters
    ----------
    params : dict
        {"url": str, "params": list[str], "method": str}
        May also be a list of such dicts.
    """
    # Accept a single dict or a list of dicts
    param_list: list[dict] = params if isinstance(params, list) else [params]

    if not param_list:
        return "No parameters discovered."

    lines: list[str] = []
    lines.append("## Discovered Parameters\n")

    for entry in param_list:
        url = entry.get("url", "?")
        method = entry.get("method", "GET").upper()
        discovered = entry.get("params", [])
        if not discovered:
            continue
        lines.append(f"### `{method}` `{url}`\n")
        lines.append(f"**{len(discovered)} parameter(s) found:**\n")
        lines.append("| # | Parameter |")
        lines.append("|---|-----------|")
        for idx, p in enumerate(sorted(discovered), 1):
            lines.append(f"| {idx} | `{p}` |")
        lines.append("")

    if len(lines) <= 1:
        return "No parameters discovered."
    return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# Vulnerability scanning
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def format_vulns(vulns: list[dict]) -> str:
    """Format vulnerability scan results as markdown.

    Parameters
    ----------
    vulns : list[dict]
        Each entry: {
            "template": str,
            "severity": str,   # critical / high / medium / low / info
            "matched": str,
            "url": str,
            "info": dict       # optional metadata from nuclei/etc.
        }
    """
    if not vulns:
        return "No vulnerabilities detected."

    # Sort by severity
    sorted_vulns = sorted(
        vulns,
        key=lambda v: _SEVERITY_ORDER.get(v.get("severity", "info").lower(), 99),
    )

    # Severity counts
    counts: dict[str, int] = {}
    for v in sorted_vulns:
        sev = v.get("severity", "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    lines: list[str] = []
    lines.append(f"## Vulnerability Scan Results ({len(sorted_vulns)} findings)\n")

    # Summary bar
    summary_parts = []
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in counts:
            summary_parts.append(f"{_severity_badge(sev)} {counts[sev]}")
    lines.append(" | ".join(summary_parts))
    lines.append("")

    # Detail table
    lines.append("| Severity | Template | URL | Matched |")
    lines.append("|----------|----------|-----|---------|")
    for v in sorted_vulns:
        sev = _severity_badge(v.get("severity", "info"))
        template = v.get("template", "-")
        url = v.get("url", "-")
        matched = v.get("matched", "-").replace("|", "\\|")
        lines.append(f"| {sev} | `{template}` | `{url}` | {matched} |")

    # Detailed info blocks for non-info findings
    detail_vulns = [v for v in sorted_vulns if v.get("severity", "").lower() != "info"]
    if detail_vulns:
        lines.append("")
        lines.append("### Details\n")
        for v in detail_vulns:
            sev = _severity_badge(v.get("severity", "info"))
            template = v.get("template", "?")
            lines.append(f"#### {sev} `{template}`\n")
            lines.append(f"- **URL:** `{v.get('url', '-')}`")
            lines.append(f"- **Matched:** {v.get('matched', '-')}")
            info = v.get("info", {})
            if info:
                if info.get("name"):
                    lines.append(f"- **Name:** {info['name']}")
                if info.get("description"):
                    lines.append(f"- **Description:** {info['description']}")
                if info.get("reference"):
                    refs = info["reference"]
                    if isinstance(refs, list):
                        for ref in refs:
                            lines.append(f"  - {ref}")
                    else:
                        lines.append(f"- **Reference:** {refs}")
                if info.get("remediation"):
                    lines.append(f"- **Remediation:** {info['remediation']}")
            lines.append("")

    return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# Security headers analysis
# ---------------------------------------------------------------------------

def format_headers_analysis(headers: dict, issues: list[str]) -> str:
    """Format security header analysis with findings.

    Parameters
    ----------
    headers : dict
        Response headers as key-value pairs.
    issues : list[str]
        List of identified security issues / missing headers.
    """
    lines: list[str] = []
    lines.append("## Security Headers Analysis\n")

    # Present headers
    lines.append("### Response Headers\n")
    lines.append("| Header | Value |")
    lines.append("|--------|-------|")
    for name, value in sorted(headers.items()):
        safe_value = str(value).replace("|", "\\|")
        lines.append(f"| `{name}` | {safe_value} |")

    # Issues / findings
    lines.append("")
    if issues:
        lines.append(f"### Findings ({len(issues)})\n")
        for issue in issues:
            # Attempt to auto-assign severity
            lower = issue.lower()
            if any(kw in lower for kw in ("missing", "absent", "not set")):
                badge = _severity_badge("medium")
            elif any(kw in lower for kw in ("insecure", "vulnerable", "weak")):
                badge = _severity_badge("high")
            elif any(kw in lower for kw in ("deprecated",)):
                badge = _severity_badge("low")
            else:
                badge = _severity_badge("info")
            lines.append(f"- {badge} {issue}")
    else:
        lines.append("No security issues identified in headers.")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JavaScript static analysis
# ---------------------------------------------------------------------------

def format_js_analysis(findings: dict) -> str:
    """Format JS static analysis results.

    Parameters
    ----------
    findings : dict
        Expected keys (all optional):
        - "endpoints": list[str]     - Discovered API endpoints
        - "secrets": list[dict]      - {"type": str, "value": str, "file": str}
        - "domains": list[str]       - Referenced domains
        - "comments": list[str]      - Interesting comments (TODOs, credentials, etc.)
        - "files": list[str]         - JS files analyzed
        - "frameworks": list[str]    - Detected frameworks
    """
    if not findings:
        return "No JS analysis data."

    lines: list[str] = []
    lines.append("## JavaScript Static Analysis\n")

    # Files analyzed
    files = findings.get("files", [])
    if files:
        lines.append(f"**Files analyzed:** {len(files)}\n")

    # Frameworks
    frameworks = findings.get("frameworks", [])
    if frameworks:
        lines.append(f"**Frameworks detected:** {', '.join(frameworks)}\n")

    # Secrets (highest priority)
    secrets = findings.get("secrets", [])
    if secrets:
        lines.append(f"### Secrets / Sensitive Data ({len(secrets)} found)\n")
        for s in secrets:
            stype = s.get("type", "unknown")
            value = s.get("value", "?")
            source = s.get("file", "?")
            lines.append(f"- [HIGH] **{stype}** in `{source}`: `{value}`")
        lines.append("")

    # Endpoints
    endpoints = findings.get("endpoints", [])
    if endpoints:
        lines.append(f"### API Endpoints ({len(endpoints)} found)\n")
        for ep in sorted(set(endpoints)):
            lines.append(f"- `{ep}`")
        lines.append("")

    # Domains
    domains = findings.get("domains", [])
    if domains:
        lines.append(f"### Referenced Domains ({len(domains)} found)\n")
        for d in sorted(set(domains)):
            lines.append(f"- `{d}`")
        lines.append("")

    # Comments
    comments = findings.get("comments", [])
    if comments:
        lines.append(f"### Interesting Comments ({len(comments)} found)\n")
        for c in comments:
            lines.append(f"- {c}")
        lines.append("")

    return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# Platform stats
# ---------------------------------------------------------------------------

def format_platform_stats(stats: dict, platform: str) -> str:
    """Format platform statistics (HackerOne, Hack The Box, etc.).

    Parameters
    ----------
    stats : dict
        Platform-specific stats. Keys vary by platform.
    platform : str
        Platform name (e.g. "HackerOne", "HTB", "Bugcrowd").
    """
    if not stats:
        return f"No stats available for {platform}."

    lines: list[str] = []
    lines.append(f"## {platform} Stats\n")

    # Render each key-value pair as a bullet list
    for key, value in stats.items():
        display_key = key.replace("_", " ").title()
        if isinstance(value, list):
            lines.append(f"- **{display_key}:**")
            for item in value:
                lines.append(f"  - {item}")
        elif isinstance(value, dict):
            lines.append(f"- **{display_key}:**")
            for sub_key, sub_val in value.items():
                sub_display = sub_key.replace("_", " ").title()
                lines.append(f"  - {sub_display}: {sub_val}")
        else:
            lines.append(f"- **{display_key}:** {value}")

    return "\n".join(lines)
