import asyncio
import json
import shutil
from typing import Any

# TODO: Integrate ScopeManager checks before running recon against targets.
# All recon functions should verify the target is in scope before proceeding.


async def run_tool(cmd: str, args: list[str], input_data: str = "", timeout: int = 120) -> tuple[str, str, int]:
    """Run a CLI tool as subprocess. Returns (stdout, stderr, returncode).
    Raises FileNotFoundError if tool not installed."""
    tool_path = shutil.which(cmd)
    if not tool_path:
        raise FileNotFoundError(f"Tool '{cmd}' not found in PATH. Install it first.")

    proc = await asyncio.create_subprocess_exec(
        tool_path, *args,
        stdin=asyncio.subprocess.PIPE if input_data else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=input_data.encode() if input_data else None),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Tool '{cmd}' timed out after {timeout}s")

    return stdout.decode(errors="replace"), stderr.decode(errors="replace"), proc.returncode


def parse_jsonl(output: str) -> list[dict]:
    """Parse newline-delimited JSON output (common for ProjectDiscovery tools)."""
    results = []
    for line in output.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return results


async def subdomain_enum(domain: str, sources: str = "", timeout: int = 120) -> list[str]:
    """Run subfinder for passive subdomain enumeration."""
    args = ["-d", domain, "-silent", "-json"]
    if sources:
        args.extend(["-sources", sources])
    stdout, stderr, rc = await run_tool("subfinder", args, timeout=timeout)
    results = parse_jsonl(stdout)
    return sorted(set(r.get("host", "") for r in results if r.get("host")))


async def tech_detect(targets: list[str], timeout: int = 120) -> list[dict]:
    """Run httpx for HTTP probing and technology detection."""
    input_data = "\n".join(targets)
    args = ["-silent", "-json", "-tech-detect", "-status-code", "-title", "-follow-redirects"]
    stdout, stderr, rc = await run_tool("httpx", args, input_data=input_data, timeout=timeout)
    return parse_jsonl(stdout)


async def port_scan(target: str, ports: str = "", top_ports: str = "100", timeout: int = 180) -> list[dict]:
    """Run naabu for port scanning."""
    args = ["-host", target, "-json", "-silent"]
    if ports:
        args.extend(["-p", ports])
    else:
        args.extend(["-top-ports", top_ports])
    stdout, stderr, rc = await run_tool("naabu", args, timeout=timeout)
    return parse_jsonl(stdout)


_VALID_DNS_RECORD_TYPES = {"a", "aaaa", "cname", "mx", "ns", "txt", "soa", "ptr", "srv", "caa"}


async def dns_resolve(domains: list[str], record_types: str = "a,aaaa,cname,mx,ns,txt", timeout: int = 60) -> list[dict]:
    """Run dnsx for DNS resolution."""
    input_data = "\n".join(domains)
    args = ["-silent", "-json", "-resp"]
    for rt in record_types.split(","):
        rt_clean = rt.strip().lower()
        if rt_clean not in _VALID_DNS_RECORD_TYPES:
            raise ValueError(
                f"Invalid DNS record type: '{rt_clean}'. "
                f"Allowed types: {sorted(_VALID_DNS_RECORD_TYPES)}"
            )
        args.append(f"-{rt_clean}")
    stdout, stderr, rc = await run_tool("dnsx", args, input_data=input_data, timeout=timeout)
    return parse_jsonl(stdout)


async def url_discovery(domain: str, providers: str = "wayback,otx,commoncrawl", timeout: int = 120) -> list[str]:
    """Run gau for historical URL discovery."""
    args = ["--subs", "--providers", providers, "--json", domain]
    stdout, stderr, rc = await run_tool("gau", args, timeout=timeout)
    # gau json mode outputs {"url": "..."}
    results = parse_jsonl(stdout)
    if results:
        return sorted(set(r.get("url", "") for r in results if r.get("url")))
    # Fallback: plain text mode
    args_plain = ["--subs", "--providers", providers, domain]
    stdout, stderr, rc = await run_tool("gau", args_plain, timeout=timeout)
    return sorted(set(line.strip() for line in stdout.splitlines() if line.strip()))
