"""Scope management for bug bounty and CTF engagements.

Tracks which domains, IPs, and URLs are in-scope, and enforces
out-of-scope exclusions before tools run against a target.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse


class ScopeManager:
    """Manages in-scope targets for bug bounty / CTF.

    Scope can be populated programmatically or loaded from a text file
    with one entry per line.  File format:

        # Comment lines start with #
        *.example.com          # wildcard domain
        example.com            # exact domain
        10.0.0.0/24            # CIDR range
        192.168.1.1            # single IP
        https://app.example.com/api  # specific URL
        !staging.example.com   # exclusion (out-of-scope)
    """

    def __init__(self, scope_file: str = ""):
        self.domains: set[str] = set()
        self.ips: set[str] = set()
        self.urls: set[str] = set()
        self.out_of_scope: set[str] = set()

        if scope_file and os.path.isfile(scope_file):
            self.load_from_file(scope_file)

    # ------------------------------------------------------------------
    # Adding targets
    # ------------------------------------------------------------------

    def add_domain(self, domain: str, wildcard: bool = True) -> None:
        """Add a domain to the scope.

        Parameters
        ----------
        domain : str
            Domain name (e.g. "example.com").
        wildcard : bool
            If True, all subdomains (*.example.com) are also in scope.
        """
        domain = domain.strip().lower().lstrip("*.")
        if wildcard:
            self.domains.add(f"*.{domain}")
        else:
            self.domains.add(domain)

    def add_ip(self, ip_or_cidr: str) -> None:
        """Add an IP address or CIDR range to the scope.

        Parameters
        ----------
        ip_or_cidr : str
            Single IP ("192.168.1.1") or CIDR ("10.0.0.0/24").
        """
        ip_or_cidr = ip_or_cidr.strip()
        # Validate by parsing -- raises ValueError on bad input
        if "/" in ip_or_cidr:
            ipaddress.ip_network(ip_or_cidr, strict=False)
        else:
            ipaddress.ip_address(ip_or_cidr)
        self.ips.add(ip_or_cidr)

    def add_url(self, url: str) -> None:
        """Add a specific URL to the scope."""
        self.urls.add(url.strip().rstrip("/"))

    def exclude(self, target: str) -> None:
        """Mark a target as explicitly out-of-scope.

        Parameters
        ----------
        target : str
            Domain, IP, CIDR, or URL to exclude.
        """
        self.out_of_scope.add(target.strip().lower().lstrip("!"))

    # ------------------------------------------------------------------
    # Scope checks
    # ------------------------------------------------------------------

    def is_in_scope(self, target: str) -> bool:
        """Check whether a URL, domain, or IP is in scope.

        Returns False if the target is explicitly out-of-scope, not
        covered by any scope entry, or if the scope is empty.
        """
        target = target.strip()
        if not target:
            return False

        # Nothing defined means nothing is in scope
        if not (self.domains or self.ips or self.urls):
            return False

        # Extract the hostname for domain/IP matching
        hostname = self._extract_hostname(target)

        # --- Out-of-scope check (always takes priority) ---
        if self._matches_exclusion(target, hostname):
            return False

        # --- Exact URL match ---
        normalized = target.rstrip("/")
        if normalized in self.urls:
            return True

        # --- URL prefix match (any in-scope URL is a prefix) ---
        for scope_url in self.urls:
            if normalized.startswith(scope_url):
                # Ensure the match is at a path boundary, not a partial hostname
                # e.g. https://t.co must NOT match https://t.co.evil.com
                rest = normalized[len(scope_url):]
                if rest == "" or rest[0] in ("/" , "?", "#", ":"):
                    return True

        # --- Domain match ---
        if hostname and self._matches_domain(hostname):
            return True

        # --- IP / CIDR match ---
        if hostname and self._matches_ip(hostname):
            return True

        return False

    # ------------------------------------------------------------------
    # File I/O
    # ------------------------------------------------------------------

    def load_from_file(self, path: str) -> None:
        """Load scope entries from a text file.

        Format: one entry per line.
        - Lines starting with ``#`` are comments.
        - Lines starting with ``!`` are exclusions.
        - CIDR or bare IPs are added as IPs.
        - Entries starting with ``http://`` or ``https://`` are URLs.
        - Everything else is treated as a domain (wildcard if ``*.`` prefix).
        """
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                if line.startswith("!"):
                    self.exclude(line)
                    continue

                self._classify_and_add(line)

    def save_to_file(self, path: str) -> None:
        """Persist the current scope to a text file."""
        lines: list[str] = []
        lines.append("# Scope file (auto-generated)")
        lines.append("# Domains")
        for d in sorted(self.domains):
            lines.append(d)
        lines.append("# IPs / CIDRs")
        for ip in sorted(self.ips):
            lines.append(ip)
        lines.append("# URLs")
        for u in sorted(self.urls):
            lines.append(u)
        if self.out_of_scope:
            lines.append("# Out-of-scope")
            for x in sorted(self.out_of_scope):
                lines.append(f"!{x}")

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(self) -> str:
        """Return a human-readable scope summary."""
        lines: list[str] = []
        lines.append("## Scope Summary\n")

        if self.domains:
            lines.append(f"**Domains ({len(self.domains)}):**")
            for d in sorted(self.domains):
                lines.append(f"  - `{d}`")
        else:
            lines.append("**Domains:** none")

        if self.ips:
            lines.append(f"**IPs / CIDRs ({len(self.ips)}):**")
            for ip in sorted(self.ips):
                lines.append(f"  - `{ip}`")
        else:
            lines.append("**IPs / CIDRs:** none")

        if self.urls:
            lines.append(f"**URLs ({len(self.urls)}):**")
            for u in sorted(self.urls):
                lines.append(f"  - `{u}`")
        else:
            lines.append("**URLs:** none")

        if self.out_of_scope:
            lines.append(f"**Out-of-scope ({len(self.out_of_scope)}):**")
            for x in sorted(self.out_of_scope):
                lines.append(f"  - `{x}`")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_hostname(target: str) -> str:
        """Pull the hostname out of a URL or bare domain/IP string."""
        if "://" in target:
            parsed = urlparse(target)
            return (parsed.hostname or "").lower()
        # Could be host:port
        host = target.split(":")[0].strip().lower()
        return host

    def _matches_domain(self, hostname: str) -> bool:
        """Check hostname against scope domains (with wildcard support)."""
        hostname = hostname.lower()
        for scope_domain in self.domains:
            sd = scope_domain.lower()
            if sd.startswith("*."):
                base = sd[2:]  # strip "*."
                # Matches the base itself or any subdomain
                if hostname == base or hostname.endswith(f".{base}"):
                    return True
            else:
                if hostname == sd:
                    return True
        return False

    def _matches_ip(self, hostname: str) -> bool:
        """Check hostname against scope IPs and CIDR ranges."""
        try:
            addr = ipaddress.ip_address(hostname)
        except ValueError:
            return False

        for scope_ip in self.ips:
            try:
                if "/" in scope_ip:
                    network = ipaddress.ip_network(scope_ip, strict=False)
                    if addr in network:
                        return True
                else:
                    if addr == ipaddress.ip_address(scope_ip):
                        return True
            except ValueError:
                continue
        return False

    def _matches_exclusion(self, target: str, hostname: str) -> bool:
        """Return True if the target matches any out-of-scope entry."""
        normalized = target.strip().lower().rstrip("/")
        hostname = hostname.lower() if hostname else ""

        for excl in self.out_of_scope:
            excl_lower = excl.lower()

            # Exact match on full target or hostname
            if normalized == excl_lower or hostname == excl_lower:
                return True

            # Wildcard domain exclusion
            if excl_lower.startswith("*."):
                base = excl_lower[2:]
                if hostname == base or hostname.endswith(f".{base}"):
                    return True

            # IP exclusion
            try:
                excl_addr = ipaddress.ip_address(excl_lower)
                target_addr = ipaddress.ip_address(hostname)
                if target_addr == excl_addr:
                    return True
            except ValueError:
                pass

            # CIDR exclusion
            if "/" in excl_lower:
                try:
                    network = ipaddress.ip_network(excl_lower, strict=False)
                    target_addr = ipaddress.ip_address(hostname)
                    if target_addr in network:
                        return True
                except ValueError:
                    pass

        return False

    def _classify_and_add(self, entry: str) -> None:
        """Classify a raw scope line and add it to the right set."""
        entry = entry.strip()

        # URL
        if entry.startswith("http://") or entry.startswith("https://"):
            self.add_url(entry)
            return

        # Wildcard domain
        if entry.startswith("*."):
            base = entry[2:]
            self.add_domain(base, wildcard=True)
            return

        # IP or CIDR
        try:
            if "/" in entry:
                ipaddress.ip_network(entry, strict=False)
                self.add_ip(entry)
                return
            else:
                ipaddress.ip_address(entry)
                self.add_ip(entry)
                return
        except ValueError:
            pass

        # Default: treat as domain (with wildcard)
        self.add_domain(entry, wildcard=True)
