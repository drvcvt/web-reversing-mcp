"""Smart HTTP client for web reversing with session management."""

# TODO: Integrate ScopeManager checks before making HTTP requests.
# The request method should verify the target URL is in scope.

import time
from typing import Any

import httpx


class WebSession:
    """Persistent HTTP session with cookie jar and auth."""

    def __init__(self, base_url: str = "", headers: dict = None, auth: tuple = None,
                 proxy: str = "", follow_redirects: bool = True, verify_ssl: bool = False,
                 timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.custom_headers = headers or {}
        self.auth = auth
        self.proxy = proxy
        self.follow_redirects = follow_redirects
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.cookies = httpx.Cookies()
        self.history: list[dict] = []  # Request/response log

    def _build_client(self) -> httpx.AsyncClient:
        kwargs = {
            "verify": self.verify_ssl,
            "follow_redirects": self.follow_redirects,
            "timeout": self.timeout,
            "cookies": self.cookies,
            "headers": {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                **self.custom_headers,
            },
        }
        if self.proxy:
            kwargs["proxy"] = self.proxy
        if self.auth:
            kwargs["auth"] = self.auth
        if self.base_url:
            kwargs["base_url"] = self.base_url
        return httpx.AsyncClient(**kwargs)

    async def request(self, method: str, url: str, data: Any = None,
                      json_body: Any = None, headers: dict = None,
                      params: dict = None) -> dict:
        """Make an HTTP request and return detailed response info."""
        start = time.time()

        async with self._build_client() as client:
            kwargs = {"headers": headers or {}}
            if params:
                kwargs["params"] = params
            if json_body is not None:
                kwargs["json"] = json_body
            elif data is not None:
                kwargs["content"] = data if isinstance(data, bytes) else data.encode()

            resp = await client.request(method, url, **kwargs)
            elapsed = time.time() - start

            # Update cookie jar
            self.cookies.update(resp.cookies)

            result = {
                "status_code": resp.status_code,
                "url": str(resp.url),
                "method": method.upper(),
                "headers": dict(resp.headers),
                "cookies": {k: v for k, v in resp.cookies.items()},
                "body": resp.text[:10000],  # Cap at 10KB
                "body_size": len(resp.content),
                "elapsed_ms": round(elapsed * 1000, 2),
                "redirect_history": [
                    {"url": str(r.url), "status": r.status_code}
                    for r in resp.history
                ],
                "content_type": resp.headers.get("content-type", ""),
                "is_json": "json" in resp.headers.get("content-type", "").lower(),
            }

            # Try to parse JSON body
            if result["is_json"]:
                try:
                    result["json"] = resp.json()
                except Exception:
                    pass

            self.history.append({
                "timestamp": time.time(),
                "method": method.upper(),
                "url": str(resp.url),
                "status": resp.status_code,
                "size": len(resp.content),
                "elapsed_ms": result["elapsed_ms"],
            })

            return result

    async def get(self, url: str, **kwargs) -> dict:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> dict:
        return await self.request("POST", url, **kwargs)

    def get_history(self) -> list[dict]:
        return self.history

    def get_cookies(self) -> dict:
        return {k: v for k, v in self.cookies.items()}

    def clear(self):
        self.cookies.clear()
        self.history.clear()


# Module-level session cache
_sessions: dict[str, WebSession] = {}
MAX_SESSIONS = 20


def get_session(name: str = "default", **kwargs) -> WebSession:
    """Get or create a named session."""
    if name not in _sessions:
        if len(_sessions) >= MAX_SESSIONS:
            # Remove the oldest session (first inserted key)
            oldest = next(iter(_sessions))
            _sessions[oldest].clear()
            del _sessions[oldest]
        _sessions[name] = WebSession(**kwargs)
    return _sessions[name]


def list_sessions() -> list[str]:
    """List active session names."""
    return list(_sessions.keys())


def close_session(name: str) -> bool:
    """Close and remove a named session."""
    if name in _sessions:
        _sessions[name].clear()
        del _sessions[name]
        return True
    return False


async def quick_request(method: str, url: str, headers: dict = None,
                        data: str = None, json_body: Any = None,
                        follow_redirects: bool = True, verify_ssl: bool = False,
                        timeout: int = 30) -> dict:
    """One-shot HTTP request without session persistence."""
    session = WebSession(
        headers=headers,
        follow_redirects=follow_redirects,
        verify_ssl=verify_ssl,
        timeout=timeout,
    )
    return await session.request(method, url, data=data, json_body=json_body)
