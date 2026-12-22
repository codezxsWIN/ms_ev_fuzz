import asyncio
import pytest
from chargefuzz.attacks import run_attacks, ATTACKS
from chargefuzz.bandit import run_bandit_campaign, UCBBandit, TEMPLATES
from chargefuzz.transport import OCPPClient, serve_csms, assert_local_url
from chargefuzz.mock_csms import MockCSMS
from chargefuzz.ws_attacks import run_ws_attacks


def test_attacks_blocked_secure():
    rows = run_attacks(secure=True)
    assert [r["attack"] for r in rows] == list(ATTACKS)
    assert all(not r["succeeded"] for r in rows), rows


def test_attacks_succeed_vulnerable():
    rows = run_attacks(secure=False)
    assert sum(r["succeeded"] for r in rows) >= 8, rows


def test_bandit_secure_clean_vulnerable_finds():
    assert run_bandit_campaign(secure=True, seed=0, budget=200)["findings"] == []
    assert len(run_bandit_campaign(secure=False, seed=0, budget=200)["findings"]) >= 1


def test_ucb_learns():
    import random
    b = UCBBandit(["a", "b"])
    rng = random.Random(0)
    for _ in range(50):
        arm = b.select(rng)
        b.update(arm, 1.0 if arm == "a" else 0.0)
    assert b.counts["a"] > b.counts["b"]


def test_localhost_guard():
    assert_local_url("ws://127.0.0.1:8765")
    with pytest.raises(ValueError):
        assert_local_url("ws://example.com:8765")


def test_websocket_roundtrip_and_attacks_secure():
    async def go():
        server = await serve_csms("127.0.0.1", 0, MockCSMS(secure=True))
        port = server.sockets[0].getsockname()[1]
        try:
            async with await OCPPClient.connect(f"ws://127.0.0.1:{port}", "STATION-A") as c:
                r = await c.call("BootNotification",
                                 {"chargeBoxId": "STATION-A", "chargePointVendor": "T",
                                  "chargePointModel": "M"})
                assert r[0] == 3 and r[2]["status"] == "Accepted"
            return port
        finally:
            server.close()
    asyncio.run(go())


def test_ws_attacks_against_secure_mock():
    async def go():
        server = await serve_csms("127.0.0.1", 0, MockCSMS(secure=True))
        port = server.sockets[0].getsockname()[1]
        try:
            # run_ws_attacks is sync/asyncio.run - call inner via thread-free path:
            from chargefuzz.ws_attacks import _run
            return await _run(f"ws://127.0.0.1:{port}")
        finally:
            server.close()
    rows = asyncio.run(go())
    assert all(not r["succeeded"] for r in rows), rows
