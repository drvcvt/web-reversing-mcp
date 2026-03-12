import json
import os

from engines.recon import run_tool, parse_jsonl

# TODO: Integrate ScopeManager checks before crawling/fuzzing targets.
# All crawler functions should verify the target is in scope before proceeding.


# Sensitive paths that must never be used as wordlists
_BLOCKED_WORDLIST_PREFIXES_UNIX = [
    "/etc/", "/proc/", "/sys/", "/dev/", "/var/log/", "/root/",
    "/home/", "/tmp/", "/run/",
]
_BLOCKED_WORDLIST_PREFIXES_WIN = [
    "c:\\windows", "c:/windows",
    "c:\\users\\", "c:/users/",
    "c:\\programdata", "c:/programdata",
]


def _validate_wordlist(path: str) -> str:
    """Validate a wordlist path to prevent arbitrary file reads.

    Checks:
    1. No path traversal (..)
    2. Must be an existing regular file (not a symlink to sensitive locations)
    3. Must not point to sensitive system directories

    Returns the validated path.
    Raises ValueError on failure.
    """
    if ".." in path:
        raise ValueError("Wordlist path must not contain '..' (path traversal).")

    resolved = os.path.realpath(path)

    if not os.path.isfile(resolved):
        raise ValueError(f"Wordlist path does not exist or is not a file: {path}")

    resolved_lower = resolved.lower().replace("\\", "/")
    for prefix in _BLOCKED_WORDLIST_PREFIXES_UNIX:
        if resolved_lower.startswith(prefix):
            raise ValueError(
                f"Wordlist path '{path}' resolves to a sensitive location ({prefix}). Blocked."
            )
    for prefix in _BLOCKED_WORDLIST_PREFIXES_WIN:
        if resolved_lower.startswith(prefix.replace("\\", "/")):
            raise ValueError(
                f"Wordlist path '{path}' resolves to a sensitive location ({prefix}). Blocked."
            )

    return path


async def web_crawl(target: str, depth: int = 3, js_crawl: bool = True, timeout: int = 180) -> list[dict]:
    """Run katana web crawler."""
    args = ["-u", target, "-json", "-silent", "-depth", str(depth)]
    if js_crawl:
        args.append("-js-crawl")
    stdout, stderr, rc = await run_tool("katana", args, timeout=timeout)
    return parse_jsonl(stdout)


async def discover_params(url: str, method: str = "GET", timeout: int = 120) -> dict:
    """Run Arjun for hidden parameter discovery."""
    args = ["-u", url, "-m", method, "--json", "-t", "10"]
    stdout, stderr, rc = await run_tool("arjun", args, timeout=timeout)
    # Arjun outputs JSON with discovered params
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return {"url": url, "params": [], "error": stdout[:500]}


async def discover_dirs(url: str, wordlist: str = "", extensions: str = "", threads: int = 40, timeout: int = 300) -> list[dict]:
    """Run ffuf for directory/file discovery."""
    args = ["-u", f"{url.rstrip('/')}/FUZZ", "-json", "-mc", "200,201,301,302,307,401,403", "-t", str(threads), "-s"]
    if wordlist:
        _validate_wordlist(wordlist)
        args.extend(["-w", wordlist])
    else:
        import os
        default_lists = [
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            os.path.expanduser("~/wordlists/common.txt"),
        ]
        chosen = next((wl for wl in default_lists if os.path.isfile(wl)), "")
        if not chosen:
            return [{"error": "No wordlist found. Provide a wordlist path or install SecLists."}]
        args.extend(["-w", chosen])
    if extensions:
        args.extend(["-e", extensions])
    stdout, stderr, rc = await run_tool("ffuf", args, timeout=timeout)
    return parse_jsonl(stdout)
