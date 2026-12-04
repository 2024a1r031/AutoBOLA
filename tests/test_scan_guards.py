"""Guard tests for /scan: rate limit, unknown target, and single-scan lock.
These do not need the target API running, because each check happens before any scan."""
import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    monkeypatch.setattr(main, "RATE_LIMIT", 3)
    main._hits.clear()
    yield
    main._hits.clear()


client = TestClient(main.app)


def test_unknown_target_rejected():
    r = client.post("/scan?target=http://evil.example")
    assert r.status_code == 400


def test_rate_limit_blocks_after_limit():
    codes = [client.post("/scan?target=bogus").status_code for _ in range(4)]
    assert codes == [400, 400, 400, 429]


def test_busy_lock_returns_409():
    assert main.SCAN_LOCK.acquire(blocking=False)
    try:
        r = client.post("/scan?target=own-api", headers={"x-forwarded-for": "10.9.9.9"})
        assert r.status_code == 409
    finally:
        main.SCAN_LOCK.release()


def test_forwarded_ip_used_for_limit():
    for _ in range(3):
        client.post("/scan?target=bogus", headers={"x-forwarded-for": "1.1.1.1"})
    r = client.post("/scan?target=bogus", headers={"x-forwarded-for": "1.1.1.1"})
    assert r.status_code == 429
    r2 = client.post("/scan?target=bogus", headers={"x-forwarded-for": "2.2.2.2"})
    assert r2.status_code == 400


def test_stream_endpoint_guards():
    codes = [client.post("/scan/stream?target=bogus").status_code for _ in range(4)]
    assert codes == [400, 400, 400, 429]
