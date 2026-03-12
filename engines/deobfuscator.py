"""JavaScript and WebAssembly reverse engineering engine."""

# TODO: Integrate ScopeManager checks before fetching JS/WASM from URLs.
# Functions that accept a URL parameter should verify it is in scope.

import json
import re
import os
import tempfile
from pathlib import Path

import httpx
import jsbeautifier

from engines.recon import run_tool
from utils.validation import validate_url


# ---------------------------------------------------------------------------
# JS Deobfuscation
# ---------------------------------------------------------------------------

async def deobfuscate_js(code: str = "", url: str = "", method: str = "webcrack", timeout: int = 60) -> dict:
    """Deobfuscate JavaScript code.

    Args:
        code: JS source code string (provide either code or url)
        url: URL to fetch JS from (provide either code or url)
        method: "webcrack" or "restringer"
        timeout: Max seconds
    Returns:
        {"original_size": int, "deobfuscated": str, "deobfuscated_size": int, "method": str, "bundles": list}
    """
    if url and not code:
        validate_url(url)
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=30) as client:
            resp = await client.get(url)
            code = resp.text

    if not code:
        return {"error": "No code provided. Supply either 'code' or 'url'."}

    result = {
        "original_size": len(code),
        "deobfuscated": "",
        "deobfuscated_size": 0,
        "method": method,
        "bundles": [],
    }

    # Write code to temp file
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(code)
        tmp_path = f.name

    try:
        if method == "webcrack":
            result = await _deob_webcrack(tmp_path, result, timeout)
        elif method == "restringer":
            result = await _deob_restringer(tmp_path, result, timeout)
        else:
            # Fallback: just beautify
            result["deobfuscated"] = beautify_js(code)
            result["deobfuscated_size"] = len(result["deobfuscated"])
            result["method"] = "beautify-only"
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return result


async def _deob_webcrack(tmp_path: str, result: dict, timeout: int) -> dict:
    """Use webcrack for deobfuscation + bundle unpacking."""
    try:
        stdout, stderr, rc = await run_tool("webcrack", [tmp_path], timeout=timeout)
        if rc == 0 and stdout.strip():
            result["deobfuscated"] = stdout
            result["deobfuscated_size"] = len(stdout)
        else:
            # Try with --output flag for bundle unpacking
            out_dir = tempfile.mkdtemp(prefix="webcrack_")
            try:
                stdout2, stderr2, rc2 = await run_tool(
                    "webcrack", [tmp_path, "-o", out_dir], timeout=timeout
                )
                # Collect unpacked files
                bundles = []
                for root, dirs, files in os.walk(out_dir):
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        rel = os.path.relpath(fpath, out_dir)
                        content = Path(fpath).read_text(encoding="utf-8", errors="replace")
                        bundles.append({"path": rel, "content": content[:5000], "size": len(content)})
                result["bundles"] = bundles
                if bundles:
                    result["deobfuscated"] = bundles[0]["content"]
                    result["deobfuscated_size"] = bundles[0]["size"]
                elif stdout.strip():
                    result["deobfuscated"] = stdout
                    result["deobfuscated_size"] = len(stdout)
            finally:
                import shutil
                shutil.rmtree(out_dir, ignore_errors=True)
    except FileNotFoundError:
        result["error"] = "webcrack not found. Install: npm install -g webcrack"
        # Fallback to beautify
        code = Path(tmp_path).read_text(encoding="utf-8", errors="replace")
        result["deobfuscated"] = beautify_js(code)
        result["deobfuscated_size"] = len(result["deobfuscated"])
        result["method"] = "beautify-fallback"
    return result


async def _deob_restringer(tmp_path: str, result: dict, timeout: int) -> dict:
    """Use restringer for deobfuscation."""
    try:
        stdout, stderr, rc = await run_tool("restringer", [tmp_path], timeout=timeout)
        if rc == 0 and stdout.strip():
            result["deobfuscated"] = stdout
            result["deobfuscated_size"] = len(stdout)
        else:
            result["error"] = f"restringer failed: {stderr[:500]}"
            code = Path(tmp_path).read_text(encoding="utf-8", errors="replace")
            result["deobfuscated"] = beautify_js(code)
            result["deobfuscated_size"] = len(result["deobfuscated"])
    except FileNotFoundError:
        result["error"] = "restringer not found. Install: npm install -g restringer"
        code = Path(tmp_path).read_text(encoding="utf-8", errors="replace")
        result["deobfuscated"] = beautify_js(code)
        result["deobfuscated_size"] = len(result["deobfuscated"])
        result["method"] = "beautify-fallback"
    return result


# ---------------------------------------------------------------------------
# JS Beautification
# ---------------------------------------------------------------------------

def beautify_js(code: str) -> str:
    """Beautify/unminify JavaScript code."""
    opts = jsbeautifier.default_options()
    opts.indent_size = 2
    opts.space_in_empty_paren = False
    opts.preserve_newlines = True
    opts.max_preserve_newlines = 2
    return jsbeautifier.beautify(code, opts)


# ---------------------------------------------------------------------------
# WASM Analysis
# ---------------------------------------------------------------------------

async def wasm_to_wat(wasm_path: str = "", wasm_url: str = "", timeout: int = 30) -> str:
    """Convert WASM binary to WAT text format.

    Args:
        wasm_path: Path to local .wasm file
        wasm_url: URL to download .wasm from
    Returns:
        WAT text representation
    """
    tmp_wasm = None
    if wasm_url and not wasm_path:
        # Download WASM file
        validate_url(wasm_url)
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=30) as client:
            resp = await client.get(wasm_url)
            with tempfile.NamedTemporaryFile(suffix=".wasm", delete=False) as f:
                f.write(resp.content)
                wasm_path = f.name
                tmp_wasm = f.name

    if not wasm_path:
        return "Error: provide either wasm_path or wasm_url"

    try:
        stdout, stderr, rc = await run_tool("wasm2wat", [wasm_path], timeout=timeout)
        if rc == 0:
            return stdout
        return f"Error: wasm2wat failed: {stderr}"
    except FileNotFoundError:
        return "Error: wasm2wat not found. Install WABT: https://github.com/WebAssembly/wabt"
    finally:
        if tmp_wasm:
            try:
                os.unlink(tmp_wasm)
            except OSError:
                pass


async def wasm_strings(wasm_path: str = "", wasm_url: str = "", min_length: int = 4, timeout: int = 30) -> list[str]:
    """Extract strings from a WASM module."""
    wat = await wasm_to_wat(wasm_path=wasm_path, wasm_url=wasm_url, timeout=timeout)
    if wat.startswith("Error:"):
        return [wat]

    # Extract string literals from WAT
    strings = re.findall(r'"([^"]*)"', wat)
    # Also extract data segment content
    data_segments = re.findall(r'\(data\s+[^"]*"([^"]*)"', wat)
    strings.extend(data_segments)

    # Filter by min length and decode escape sequences
    result = []
    for s in strings:
        decoded = s.encode().decode("unicode_escape", errors="replace")
        if len(decoded) >= min_length:
            result.append(decoded)

    return sorted(set(result))


# ---------------------------------------------------------------------------
# JS Static Analysis
# ---------------------------------------------------------------------------

async def analyze_js(code: str = "", url: str = "", timeout: int = 30) -> dict:
    """Static analysis of JavaScript for endpoints, secrets, domains.

    Returns dict with keys: endpoints, secrets, domains, comments, frameworks
    """
    if url and not code:
        validate_url(url)
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=30) as client:
            resp = await client.get(url)
            code = resp.text

    if not code:
        return {"error": "No code provided"}

    findings = {
        "endpoints": [],
        "secrets": [],
        "domains": [],
        "comments": [],
        "frameworks": [],
    }

    # --- Endpoint extraction ---
    # API paths
    api_patterns = [
        r'["\'](/api/[a-zA-Z0-9_/{}.-]+)["\']',
        r'["\'](/v[0-9]+/[a-zA-Z0-9_/{}.-]+)["\']',
        r'["\'](/graphql[a-zA-Z0-9_/{}.-]*)["\']',
        r'["\'](/rest/[a-zA-Z0-9_/{}.-]+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'\.(?:get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'axios\.[a-z]+\(["\']([^"\']+)["\']',
        r'XMLHttpRequest.*?\.open\(["\'][A-Z]+["\']\s*,\s*["\']([^"\']+)["\']',
        r'url:\s*["\']([^"\']+)["\']',
        r'endpoint:\s*["\']([^"\']+)["\']',
        r'href:\s*["\'](/[^"\']+)["\']',
    ]
    for pattern in api_patterns:
        findings["endpoints"].extend(re.findall(pattern, code))

    # --- Secret patterns ---
    secret_patterns = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "Google API Key": r"AIza[0-9A-Za-z_-]{35}",
        "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,255}",
        "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,250}",
        "JWT": r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
        "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "Stripe Key": r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}",
        "Firebase URL": r"https://[a-z0-9-]+\.firebaseio\.com",
        "Generic API Key": r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']([A-Za-z0-9_-]{20,})["\']',
        "Generic Password": r'(?:password|passwd|pwd|secret)\s*[:=]\s*["\']([^"\']{8,})["\']',
    }
    for stype, pattern in secret_patterns.items():
        matches = re.findall(pattern, code)
        for m in matches:
            val = m if isinstance(m, str) else m[0] if m else ""
            if len(val) > 4:
                findings["secrets"].append({"type": stype, "value": val[:100], "file": url or "inline"})

    # --- Domain extraction ---
    domain_pattern = r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
    raw_domains = re.findall(domain_pattern, code)
    # Filter out common CDN/noise
    noise = {"w3.org", "schema.org", "fonts.googleapis.com", "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com"}
    findings["domains"] = sorted(set(d for d in raw_domains if d not in noise))

    # --- Interesting comments ---
    findings["comments"] = []
    for pattern in [r'//\s*((?:TODO|FIXME|HACK|BUG|XXX|SECURITY|DEBUG|TEMP|PASSWORD|SECRET|KEY|TOKEN).*)',
                     r'/\*\s*((?:TODO|FIXME|HACK|BUG|XXX|SECURITY|DEBUG|TEMP|PASSWORD|SECRET|KEY|TOKEN)[\s\S]*?)\*/']:
        for m in re.finditer(pattern, code, re.IGNORECASE):
            findings["comments"].append(m.group(1).strip()[:200])

    # --- Framework detection ---
    framework_signals = {
        "React": [r"React\.", r"createElement", r"__REACT", r"ReactDOM"],
        "Angular": [r"angular\.", r"ng-", r"@angular/", r"__ng_"],
        "Vue.js": [r"Vue\.", r"__vue__", r"v-bind", r"v-model"],
        "jQuery": [r"jQuery", r"\$\(", r"\.ajax\("],
        "Next.js": [r"__NEXT_DATA__", r"next/"],
        "Nuxt": [r"__NUXT__", r"nuxt"],
        "Svelte": [r"svelte", r"\$\$"],
        "Ember": [r"Ember\.", r"ember"],
        "Backbone": [r"Backbone\.", r"backbone"],
        "Express": [r"express\(\)", r"app\.listen"],
        "GraphQL": [r"graphql", r"__schema", r"mutation\s*\{", r"query\s*\{"],
        "WebSocket": [r"new\s+WebSocket", r"ws://", r"wss://"],
        "Socket.io": [r"socket\.io", r"io\.connect"],
    }
    for fw, patterns in framework_signals.items():
        for p in patterns:
            if re.search(p, code, re.IGNORECASE):
                findings["frameworks"].append(fw)
                break

    # Deduplicate endpoints
    findings["endpoints"] = sorted(set(findings["endpoints"]))
    findings["frameworks"] = sorted(set(findings["frameworks"]))

    return findings
