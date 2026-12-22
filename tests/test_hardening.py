"""Real-world hardening: config, permission gate, exit codes, --json,
structured logging, and fuzz-the-fuzzer garbage-server tests.

No test here connects anywhere external: remote URLs are only ever passed
to the permission gate / a mocked run_ws_attacks, never dialed.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import re
import threading
import time

import pytest
import websockets
from websockets.exceptions import ConnectionClosed

from chargefuzz import transport
from chargefuzz.__main__ import main
from chargefuzz.config import Config, load_config
from chargefuzz.transport import (
    CallTimeoutError,
    ChargeFuzzError,
    ConnectError,
    ConnectionClosedError,
    OCPPClient,
    PermissionGateError,
    assert_local_url,
    is_local_url,
)
from chargefuzz.ws_attacks import run_ws_attacks


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("CHARGEFUZZ_TIMEOUT", "CHARGEFUZZ_RETRIES",
                 "CHARGEFUZZ_LOG_LEVEL", "CHARGEFUZZ_CONFIG"):
        monkeypatch.delenv(name, raising=False)


# ---------------------------------------------------------------- config

def test_config_defaults():
    cfg = load_config(env={})
    assert (cfg.timeout, cfg.retries, cfg.log_level) == (5.0, 2, "INFO")
    assert Config() == cfg


def test_config_toml_and_json_files(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('timeout = 1.5\nretries = 4\nlog_level = "debug"\n')
    cfg = load_config(str(toml), env={})
    assert (cfg.timeout, cfg.retries, cfg.log_level) == (1.5, 4, "DEBUG")

    nested = tmp_path / "n.toml"
    nested.write_text('[chargefuzz]\ntimeout = 2.5\n')
    assert load_config(str(nested), env={}).timeout == 2.5

    js = tmp_path / "c.json"
    js.write_text(json.dumps({"timeout": 3, "retries": 0, "log_level": "WARNING"}))
    cfg = load_config(str(js), env={})
    assert (cfg.timeout, cfg.retries, cfg.log_level) == (3.0, 0, "WARNING")


def test_config_precedence_env_over_file_over_defaults(tmp_path):
    f = tmp_path / "c.toml"
    f.write_text('timeout = 1.5\nretries = 4\nlog_level = "ERROR"\n')
    cfg = load_config(str(f), env={"CHARGEFUZZ_TIMEOUT": "9",
                                   "CHARGEFUZZ_LOG_LEVEL": "debug"})
    assert cfg.timeout == 9.0        # env beats file
    assert cfg.retries == 4          # file beats default
    assert cfg.log_level == "DEBUG"  # env beats file, case-insensitive


def test_config_env_path_and_cli_override(tmp_path, monkeypatch, capsys):
    f = tmp_path / "c.json"
    f.write_text(json.dumps({"timeout": 7.0, "retries": 3}))
    monkeypatch.setenv("CHARGEFUZZ_CONFIG", str(f))
    assert load_config().timeout == 7.0
    # CLI flags beat env/file: --timeout shows up in the dispatch log.
    assert main(["--timeout", "0.25", "attack"]) == 0
    assert "timeout=0.25" in capsys.readouterr().err


@pytest.mark.parametrize("env", [
    {"CHARGEFUZZ_TIMEOUT": "soon"},
    {"CHARGEFUZZ_TIMEOUT": "-1"},
    {"CHARGEFUZZ_RETRIES": "1.5"},
    {"CHARGEFUZZ_RETRIES": "-2"},
    {"CHARGEFUZZ_LOG_LEVEL": "LOUD"},
])
def test_config_invalid_env_rejected(env):
    with pytest.raises(ValueError):
        load_config(env=env)


def test_config_missing_or_broken_file_rejected(tmp_path):
    with pytest.raises(OSError):
        load_config(str(tmp_path / "nope.toml"), env={})
    bad = tmp_path / "bad.toml"
    bad.write_text("timeout = [unclosed")
    with pytest.raises(ValueError):
        load_config(str(bad), env={})
    # ...and through the CLI that is exit 2, no traceback.
    assert main(["--config", str(tmp_path / "nope.toml"), "attack"]) == 2


# ---------------------------------------------------------- permission gate

def test_assert_local_url_gate():
    for url in ("ws://localhost:8765", "ws://127.0.0.1:8765", "wss://[::1]:8765"):
        assert_local_url(url)
        assert is_local_url(url)
    with pytest.raises(PermissionGateError):
        assert_local_url("ws://example.com:8765")
    with pytest.raises(ValueError):  # backward compat: gate is a ValueError
        assert_local_url("ws://192.168.1.10:8765")
    assert_local_url("ws://example.com:8765", allow_remote=True)  # opt-in
    assert not is_local_url("ws://example.com:8765")
    for bad in ("http://127.0.0.1:8765", "127.0.0.1:8765", "ws://", "", None):
        with pytest.raises(ValueError):
            assert_local_url(bad, allow_remote=True)  # malformed always refused


def test_cli_permission_gate_refuses_without_flag(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr("chargefuzz.ws_attacks.run_ws_attacks",
                        lambda *a, **k: calls.append((a, k)) or [])
    rc = main(["fuzz-url", "ws://example.com:8765"])
    assert rc == 2
    assert calls == []  # refused before any connection attempt
    err = capsys.readouterr().err
    assert "--i-have-written-permission" in err
    assert "Traceback" not in err


def test_cli_permission_flag_warns_loudly_and_threads_through(monkeypatch, capsys):
    seen = {}

    def fake(url, allow_remote=False, timeout=None, retries=None):
        seen.update(url=url, allow_remote=allow_remote,
                    timeout=timeout, retries=retries)
        return [{"attack": "x", "succeeded": False, "detail": "blocked"}]

    monkeypatch.setattr("chargefuzz.ws_attacks.run_ws_attacks", fake)
    rc = main(["fuzz-url", "ws://example.com:8765",
               "--i-have-written-permission", "--timeout", "1.25", "--retries", "0"])
    assert rc == 0
    assert seen == {"url": "ws://example.com:8765", "allow_remote": True,
                    "timeout": 1.25, "retries": 0}
    err = capsys.readouterr().err
    assert "WARNING" in err and "NON-LOCAL" in err and "example.com" in err


def test_cli_permission_flag_on_localhost_no_banner(monkeypatch, capsys):
    monkeypatch.setattr("chargefuzz.ws_attacks.run_ws_attacks",
                        lambda *a, **k: [])
    assert main(["fuzz-url", "ws://127.0.0.1:8765",
                 "--i-have-written-permission"]) == 0
    assert "NON-LOCAL" not in capsys.readouterr().err


def test_run_ws_attacks_gate_raises_before_connecting():
    with pytest.raises(PermissionGateError):
        run_ws_attacks("ws://example.com:8765")


# --------------------------------------------------------------- exit codes

def test_exit_codes_attack_and_campaign(capsys):
    assert main(["attack"]) == 0                 # secure mock: clean
    assert main(["attack", "--vulnerable"]) == 1  # findings, even in demo
    capsys.readouterr()
    assert main(["campaign", "--budget", "50"]) == 0
    capsys.readouterr()
    assert main(["campaign", "--vulnerable", "--budget", "50"]) == 1
    capsys.readouterr()


def test_exit_codes_fuzz_url_mocked(monkeypatch, capsys):
    monkeypatch.setattr(
        "chargefuzz.ws_attacks.run_ws_attacks",
        lambda *a, **k: [{"attack": "x", "succeeded": True, "detail": "d"}])
    assert main(["fuzz-url", "ws://127.0.0.1:8765"]) == 1
    monkeypatch.setattr("chargefuzz.ws_attacks.run_ws_attacks",
                        lambda *a, **k: [])
    assert main(["fuzz-url", "ws://127.0.0.1:8765"]) == 0
    capsys.readouterr()


def test_exit_code_2_on_runtime_errors(capsys):
    # Bad URL, connection refused (localhost, nothing listening), bad flag value.
    assert main(["fuzz-url", "not-a-url"]) == 2
    assert main(["fuzz-url", "--timeout", "0.3", "--retries", "0",
                 "ws://127.0.0.1:9"]) == 2
    assert main(["attack", "--timeout", "-1"]) == 2
    assert main(["campaign", "--budget", "0"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err and "Traceback" not in err
    with pytest.raises(SystemExit) as exc:  # argparse usage error
        main(["campaign", "--strategy", "nope"])
    assert exc.value.code == 2


# -------------------------------------------------------------------- --json

def test_json_attack_both_positions(capsys):
    for argv in (["--json", "attack"], ["attack", "--json"]):
        assert main(argv) == 0
        out = capsys.readouterr().out
        data = json.loads(out)  # stdout is pure JSON; logs went to stderr
        assert data["command"] == "attack" and data["findings"] == 0
        assert len(data["results"]) == 9
    assert main(["attack", "--vulnerable", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] == 9


def test_json_fuzz_url_campaign_report(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        "chargefuzz.ws_attacks.run_ws_attacks",
        lambda *a, **k: [{"attack": "x", "succeeded": True, "detail": "d"}])
    assert main(["--json", "fuzz-url", "ws://127.0.0.1:8765"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] == 1 and data["results"][0]["attack"] == "x"

    assert main(["campaign", "--budget", "50", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []

    out_dir = tmp_path / "rep"
    assert main(["report", "--out", str(out_dir), "--budget", "30",
                 "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["paths"]) == {"html", "sarif", "json"}
    for path in data["paths"].values():
        assert os.path.isfile(path)


def test_structured_logging_to_stderr(capsys):
    assert main(["--verbose", "--json", "attack"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)  # still parseable with verbose logging on
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4} "
                     r"(INFO|DEBUG) chargefuzz\.cli:", captured.err)
    assert main(["--log-level", "ERROR", "attack"]) == 0
    assert "chargefuzz.cli" not in capsys.readouterr().err


# ------------------------------------------------------------- transport unit

def test_connect_retries_with_backoff(monkeypatch):
    attempts = []

    async def always_refused(*a, **k):
        attempts.append(1)
        raise ConnectionRefusedError("nope")

    monkeypatch.setattr(transport.websockets, "connect", always_refused)
    with pytest.raises(ConnectError):
        asyncio.run(OCPPClient.connect("ws://127.0.0.1:9", "S1",
                                       timeout=0.5, retries=2, backoff=0.01))
    assert len(attempts) == 3  # first attempt + 2 retries


def test_connect_retry_then_success(monkeypatch):
    attempts = []
    sentinel = object()

    async def flaky(*a, **k):
        attempts.append(1)
        if len(attempts) < 3:
            raise ConnectionRefusedError("nope")
        return sentinel

    monkeypatch.setattr(transport.websockets, "connect", flaky)
    client = asyncio.run(OCPPClient.connect("ws://127.0.0.1:9", "S1",
                                            retries=2, backoff=0.01))
    assert client.websocket is sentinel and len(attempts) == 3


# ------------------------------------------------------- garbage WS servers

async def _serve(handler):
    server = await websockets.serve(handler, "127.0.0.1", 0,
                                    subprotocols=["ocpp1.6"])
    return server, server.sockets[0].getsockname()[1]


def test_call_skips_malformed_frames_until_valid_reply():
    async def handler(ws):
        raw = await ws.recv()
        msg_id = json.loads(raw)[1]
        await ws.send(b"\x00\xff\xfe random binary")
        await ws.send("this is not json {{{")
        await ws.send(json.dumps({"not": "a list"}))
        await ws.send(json.dumps([3, "wrong-id", {"status": "Accepted"}]))
        await ws.send(json.dumps([2, "server-call", "Reset", {}]))
        await ws.send(json.dumps([3, msg_id, {"status": "Accepted"}]))
        await ws.wait_closed()

    async def go():
        server, port = await _serve(handler)
        try:
            async with await OCPPClient.connect(
                    f"ws://127.0.0.1:{port}", "S1", timeout=2) as c:
                return await c.call("BootNotification", {})
        finally:
            server.close()
            await server.wait_closed()

    resp = asyncio.run(go())
    assert resp[0] == 3 and resp[2]["status"] == "Accepted"


@pytest.mark.parametrize("mode", ["disconnect", "silent", "huge", "garbage"])
def test_call_clean_error_against_garbage_server(mode):
    async def handler(ws):
        try:
            if mode == "disconnect":
                await ws.recv()
                await ws.close()
            elif mode == "silent":
                async for _ in ws:
                    pass  # never reply
            elif mode == "huge":
                await ws.recv()
                await ws.send("x" * (3 * 1024 * 1024))  # > client max_size
                await ws.wait_closed()
            else:  # garbage: random bytes, invalid JSON, then silence
                await ws.recv()
                await ws.send(os.urandom(512))
                await ws.send("\x00\x01 not json")
                async for _ in ws:
                    pass
        except (ConnectionClosed, Exception):
            pass

    async def go():
        server, port = await _serve(handler)
        try:
            client = await OCPPClient.connect(f"ws://127.0.0.1:{port}", "S1",
                                              timeout=0.4, retries=0)
            try:
                with pytest.raises(ChargeFuzzError):
                    await client.call("BootNotification", {}, timeout=0.4)
            finally:
                await client.close()
        finally:
            server.close()
            await server.wait_closed()

    start = time.monotonic()
    asyncio.run(go())
    assert time.monotonic() - start < 10  # no hang


def test_call_disconnect_and_timeout_error_types():
    async def disconnecting(ws):
        await ws.recv()
        await ws.close()

    async def silent(ws):
        async for _ in ws:
            pass

    async def go(handler):
        server, port = await _serve(handler)
        try:
            client = await OCPPClient.connect(f"ws://127.0.0.1:{port}", "S1",
                                              timeout=0.3, retries=0)
            try:
                await client.call("Heartbeat", {})
            finally:
                await client.close()
        finally:
            server.close()
            await server.wait_closed()

    with pytest.raises(ConnectionClosedError):
        asyncio.run(go(disconnecting))
    with pytest.raises(CallTimeoutError):
        asyncio.run(go(silent))
    # Both stay catchable as the builtin types callers already expect.
    assert issubclass(ConnectionClosedError, ConnectionError)
    assert issubclass(CallTimeoutError, TimeoutError)


def test_reconnect_helper():
    async def handler(ws):
        try:
            async for raw in ws:
                msg = json.loads(raw)
                await ws.send(json.dumps([3, msg[1], {"status": "Accepted"}]))
        except ConnectionClosed:
            pass

    async def go():
        server, port = await _serve(handler)
        try:
            client = await OCPPClient.connect(f"ws://127.0.0.1:{port}", "S1",
                                              timeout=2, retries=0)
            assert (await client.call("Heartbeat", {}))[0] == 3
            await client.websocket.close()  # simulate a dropped socket
            assert client.closed
            await client.reconnect()
            assert not client.closed
            assert (await client.call("Heartbeat", {}))[0] == 3
            await client.close()
            await client.close()  # idempotent
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(go())


class ThreadServer:
    """Raw garbage WS server on its own loop/thread (for sync entry points)."""

    def __init__(self, handler):
        self.handler = handler

    def __enter__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        async def start():
            return await websockets.serve(self.handler, "127.0.0.1", 0,
                                          subprotocols=["ocpp1.6"])

        fut = asyncio.run_coroutine_threadsafe(start(), self.loop)
        self.server = fut.result(timeout=5)
        self.port = self.server.sockets[0].getsockname()[1]
        return f"ws://127.0.0.1:{self.port}"

    def __exit__(self, *exc):
        self.loop.call_soon_threadsafe(self.server.close)
        try:
            asyncio.run_coroutine_threadsafe(
                self.server.wait_closed(), self.loop).result(timeout=5)
        except Exception:
            pass
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)


def _garbage_handler(mode):
    async def handler(ws):
        try:
            if mode == "disconnect":
                await ws.recv()
                await ws.close()
            elif mode == "silent":
                async for _ in ws:
                    pass
            else:  # garbage frames, huge frame, then drop
                await ws.send(os.urandom(256))
                await ws.send("not json at all")
                await ws.recv()
                await ws.send("y" * (3 * 1024 * 1024))
                await ws.wait_closed()
        except Exception:
            pass
    return handler


@pytest.mark.parametrize("mode", ["disconnect", "silent", "garbage"])
def test_run_ws_attacks_survives_garbage_server(mode):
    with ThreadServer(_garbage_handler(mode)) as url:
        start = time.monotonic()
        results = run_ws_attacks(url, timeout=0.25, retries=0)
        elapsed = time.monotonic() - start
    assert elapsed < 20, f"{mode}: took {elapsed:.1f}s (hang?)"
    assert [r["attack"] for r in results] == [
        "cross_station_stop", "replay_stop", "idtag_enumeration",
        "billing_manipulation", "out_of_order_stop", "malformed_payload"]
    assert all(isinstance(r["succeeded"], bool) and r["detail"]
               for r in results)
    if mode == "silent":
        # Nothing answered, so nothing can have succeeded.
        assert all(not r["succeeded"] for r in results), results


def test_cli_fuzz_url_against_garbage_server(capsys):
    with ThreadServer(_garbage_handler("silent")) as url:
        rc = main(["fuzz-url", url, "--timeout", "0.25", "--retries", "0",
                   "--json"])
    assert rc == 0  # clean: no attack succeeded against a silent server
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] == 0 and len(data["results"]) == 6
