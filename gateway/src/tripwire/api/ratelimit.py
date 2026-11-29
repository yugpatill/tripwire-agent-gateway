"""Client IP behind trusted proxies, and a per-IP limit for public routes.

`client_ip` reads X-Forwarded-For only as far as the operator's own proxies go
(`TRIPWIRE_TRUSTED_PROXY_HOPS`). Each proxy appends the address it received the
request from, so with N trusted proxies the client is the N-th entry from the
right. Entries further left came from the client itself and are not trusted:
taking the first entry, as the playground used to, let a visitor pick any IP
and walk around per-IP limits.

`public_rate_limit` is a fixed one-minute window per client IP in Redis, for the
routes that need no API key or sign-in (the playground and /v1/auth). It is best
effort: if Redis is unavailable the request goes through, because these routes
have their own limits behind them (login attempts, the playground's hourly and
daily caps).
"""

from __future__ import annotations

import ipaddress
import time

import structlog
from fastapi import HTTPException, WebSocketException, status
from starlette.requests import HTTPConnection

from tripwire.config import Settings
from tripwire.playground.store import hash_ip

log = structlog.get_logger(__name__)
WINDOW_S = 60


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(conn: HTTPConnection, hops: int) -> str:
    """The client's address, trusting X-Forwarded-For only for `hops` proxies."""
    peer = conn.client.host if conn.client else "unknown"
    if hops <= 0:
        return peer
    chain = [p for p in conn.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    if not chain:
        return peer
    # Fewer entries than proxies: the request skipped one of them, use the leftmost.
    candidate = chain[-hops] if len(chain) >= hops else chain[0]
    return _valid_ip(candidate) or peer


async def public_rate_limit(conn: HTTPConnection) -> None:
    """FastAPI dependency: 429 (or WebSocket close 1008) over the per-minute limit."""
    settings: Settings = conn.app.state.settings
    limit = settings.tripwire_public_rate_limit_per_min
    if limit <= 0:
        return
    ip = client_ip(conn, settings.proxy_hops)
    window = int(time.time() // WINDOW_S)
    key = f"tripwire:rl:{hash_ip(ip, settings.jwt_secret.get_secret_value())}:{window}"
    try:
        redis = conn.app.state.redis
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, WINDOW_S * 2)
    except Exception as exc:  # best effort, see module docstring
        log.warning("ratelimit.unavailable", error=repr(exc))
        return
    if count > limit:
        if conn.scope["type"] == "websocket":
            raise WebSocketException(
                code=status.WS_1008_POLICY_VIOLATION, reason="Too many requests"
            )
        retry = WINDOW_S - int(time.time()) % WINDOW_S
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many requests; try again in a minute",
            headers={"Retry-After": str(retry)},
        )
