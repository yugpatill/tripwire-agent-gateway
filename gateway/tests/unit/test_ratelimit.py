"""Client IP behind trusted proxies, and the per-IP limit on public routes."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tripwire.api.ratelimit import client_ip, public_rate_limit
from tripwire.config import Settings


class FakeRedis:
    def __init__(self, fail: bool = False) -> None:
        self.counts: dict[str, int] = {}
        self.fail = fail

    async def incr(self, key: str) -> int:
        if self.fail:
            raise ConnectionError("redis down")
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    async def expire(self, key: str, seconds: int) -> bool:
        return True


def make_app(redis: Any = None, **settings: Any) -> FastAPI:
    app = FastAPI()
    app.state.settings = Settings(jwt_secret="t" * 32, **settings)
    app.state.redis = redis or FakeRedis()

    @app.get("/ip")
    async def ip(request: Request) -> dict[str, str]:
        return {"ip": client_ip(request, request.app.state.settings.proxy_hops)}

    @app.get("/limited", dependencies=[Depends(public_rate_limit)])
    async def limited() -> dict[str, bool]:
        return {"ok": True}

    @app.websocket("/ws", dependencies=[Depends(public_rate_limit)])
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_json({"ok": True})
        await socket.close()

    return app


def ip_of(app: FastAPI, xff: str | None) -> str:
    headers = {"X-Forwarded-For": xff} if xff is not None else {}
    with TestClient(app) as c:
        out: str = c.get("/ip", headers=headers).json()["ip"]
    return out


def test_no_trusted_proxy_ignores_forwarded_for() -> None:
    assert ip_of(make_app(), "203.0.113.9") == "testclient"


def test_one_hop_takes_the_entry_the_proxy_appended() -> None:
    app = make_app(tripwire_trusted_proxy_hops=1)
    # The client sent a forged first entry; the proxy appended the real address.
    assert ip_of(app, "1.2.3.4, 198.51.100.7") == "198.51.100.7"
    assert ip_of(app, "198.51.100.7") == "198.51.100.7"


def test_two_hops_skip_the_inner_proxy() -> None:
    app = make_app(tripwire_trusted_proxy_hops=2)
    assert ip_of(app, "1.2.3.4, 198.51.100.7, 10.0.0.2") == "198.51.100.7"
    # Fewer entries than hops: the leftmost one.
    assert ip_of(app, "198.51.100.7") == "198.51.100.7"


def test_invalid_or_missing_forwarded_for_falls_back_to_peer() -> None:
    app = make_app(tripwire_trusted_proxy_hops=1)
    assert ip_of(app, "not-an-ip") == "testclient"
    assert ip_of(app, None) == "testclient"


def test_legacy_playground_flag_means_one_hop() -> None:
    assert Settings(playground_trust_forwarded=True).proxy_hops == 1
    assert Settings(playground_trust_forwarded=True, tripwire_trusted_proxy_hops=2).proxy_hops == 2
    assert Settings().proxy_hops == 0


def test_limit_returns_429_with_retry_after() -> None:
    app = make_app(tripwire_public_rate_limit_per_min=3)
    with TestClient(app) as c:
        assert [c.get("/limited").status_code for _ in range(3)] == [200, 200, 200]
        r = c.get("/limited")
    assert r.status_code == 429
    assert 1 <= int(r.headers["Retry-After"]) <= 60


def test_limit_is_per_client_ip_and_not_spoofable() -> None:
    app = make_app(tripwire_public_rate_limit_per_min=1, tripwire_trusted_proxy_hops=1)
    with TestClient(app) as c:
        assert c.get("/limited", headers={"X-Forwarded-For": "198.51.100.7"}).status_code == 200
        # A forged leftmost entry does not buy a fresh quota.
        r = c.get("/limited", headers={"X-Forwarded-For": "9.9.9.9, 198.51.100.7"})
        assert r.status_code == 429
        # A different client behind the same proxy has its own quota.
        assert c.get("/limited", headers={"X-Forwarded-For": "198.51.100.8"}).status_code == 200


def test_zero_disables_the_limit() -> None:
    app = make_app(tripwire_public_rate_limit_per_min=0)
    with TestClient(app) as c:
        assert all(c.get("/limited").status_code == 200 for _ in range(5))


def test_redis_down_lets_requests_through() -> None:
    app = make_app(FakeRedis(fail=True), tripwire_public_rate_limit_per_min=1)
    with TestClient(app) as c:
        assert [c.get("/limited").status_code for _ in range(3)] == [200, 200, 200]


def test_websocket_over_limit_is_closed_with_policy_violation() -> None:
    app = make_app(tripwire_public_rate_limit_per_min=1)
    with TestClient(app) as c:
        with c.websocket_connect("/ws") as ws:
            assert ws.receive_json() == {"ok": True}
        with pytest.raises(WebSocketDisconnect) as exc:
            with c.websocket_connect("/ws") as ws:
                ws.receive_json()
    assert exc.value.code == 1008


def test_public_routers_carry_the_limit() -> None:
    from tripwire.api import auth, playground

    for router in (auth.router, playground.router):
        assert any(d.dependency is public_rate_limit for d in router.dependencies)
