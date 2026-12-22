"""WebSocket OCPP transport, hardened against hostile/garbage servers.

Safety model: targets are localhost-only by default. A non-local URL is
refused unless the caller explicitly passes ``allow_remote=True`` (the CLI
only does that behind ``--i-have-written-permission``). Nothing in this
module connects anywhere on import.

Robustness model: a server may send random bytes, binary frames, invalid
JSON, non-list JSON, replies with the wrong id, huge frames, disconnect
mid-call, or never reply. ``OCPPClient.call`` skips malformed frames until
its deadline, then raises a clean ``CallTimeoutError``; a disconnect raises
``ConnectionClosedError``. It never hangs past the timeout and never leaks
raw websockets exceptions to callers.
"""
import asyncio
import json
import logging
from urllib.parse import urlparse
from uuid import uuid4

import websockets
from websockets.exceptions import ConnectionClosed, WebSocketException

logger = logging.getLogger("chargefuzz.transport")

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
# OCPP messages are small; cap frames so a garbage/huge frame closes the
# connection cleanly instead of exhausting memory.
MAX_FRAME_SIZE = 2 ** 20  # 1 MiB


class ChargeFuzzError(Exception):
    """Base class for expected ChargeFuzz runtime errors (CLI exit 2)."""


class PermissionGateError(ChargeFuzzError, ValueError):
    """Non-local target refused without explicit written-permission opt-in."""


class ConnectError(ChargeFuzzError, ConnectionError):
    """Could not establish a WebSocket connection (after retries)."""


class ConnectionClosedError(ChargeFuzzError, ConnectionError):
    """Server disconnected (or the socket died) mid-call."""


class CallTimeoutError(ChargeFuzzError, TimeoutError):
    """No matching reply arrived before the call deadline."""


def is_local_url(url):
    """True iff ``url`` is a ws/wss URL pointing at localhost."""
    try:
        parsed = urlparse(url)
    except (ValueError, AttributeError):
        return False
    return parsed.scheme in ("ws", "wss") and parsed.hostname in LOCAL_HOSTS


def assert_local_url(url, allow_remote=False):
    """Validate a target URL; refuse non-local hosts unless allowed.

    Raises ``ValueError`` for malformed URLs (bad/missing scheme or host)
    regardless of ``allow_remote``, and ``PermissionGateError`` (a
    ``ValueError`` subclass) for a well-formed non-local URL when
    ``allow_remote`` is False.
    """
    parsed = urlparse(url) if isinstance(url, str) else None
    if parsed is None or parsed.scheme not in ("ws", "wss") or not parsed.hostname:
        raise ValueError(f"URL must be a ws:// or wss:// URL with a host, got: {url!r}")
    if parsed.hostname in LOCAL_HOSTS:
        return
    if allow_remote:
        logger.warning("non-local target allowed by explicit opt-in: %s", url)
        return
    raise PermissionGateError(
        f"refusing non-local target {parsed.hostname!r}: ChargeFuzz is "
        "localhost-only unless you pass --i-have-written-permission "
        "(only for systems you own or are authorized in writing to test)")


class OCPPClient:
    """One charge-point WebSocket connection speaking OCPP-J."""

    def __init__(self, websocket, station_id, url=None, timeout=5.0,
                 retries=2, allow_remote=False):
        self.websocket = websocket
        self.station_id = station_id
        self.url = url
        self.timeout = timeout
        self.retries = retries
        self.allow_remote = allow_remote

    @classmethod
    async def connect(cls, url, station_id, timeout=5.0, retries=2,
                      allow_remote=False, backoff=0.25):
        """Connect to ``url``/``station_id`` with timeout + retry/backoff.

        ``retries`` is the number of retries after the first attempt
        (total attempts = retries + 1), sleeping ``backoff * 2**n``
        (capped at 5s) between attempts. Raises ``PermissionGateError``
        before any network activity for a refused target, ``ConnectError``
        when every attempt fails.
        """
        assert_local_url(url, allow_remote=allow_remote)
        from urllib.parse import quote as _q
        full_url = f"{url.rstrip('/')}/{_q(str(station_id), safe='')}"
        last_exc = None
        for attempt in range(retries + 1):
            try:
                websocket = await websockets.connect(
                    full_url,
                    subprotocols=["ocpp1.6"],
                    open_timeout=timeout,
                    close_timeout=min(timeout, 5.0),
                    max_size=MAX_FRAME_SIZE,
                    proxy=None,  # never route a lab target through a proxy
                )
                logger.info("connected station=%s url=%s attempt=%d",
                            station_id, full_url, attempt + 1)
                return cls(websocket, station_id, url=url, timeout=timeout,
                           retries=retries, allow_remote=allow_remote)
            except (OSError, TimeoutError, asyncio.TimeoutError,
                    WebSocketException) as exc:
                last_exc = exc
                logger.warning("connect attempt %d/%d to %s failed: %s: %s",
                               attempt + 1, retries + 1, full_url,
                               type(exc).__name__, exc)
                if attempt < retries:
                    await asyncio.sleep(min(backoff * (2 ** attempt), 5.0))
        raise ConnectError(
            f"could not connect to {full_url} after {retries + 1} "
            f"attempt(s): {type(last_exc).__name__}: {last_exc}") from last_exc

    @property
    def closed(self):
        ws = self.websocket
        if ws is None:
            return True
        if getattr(ws, "close_code", None) is not None:
            return True
        state = getattr(ws, "state", None)
        return state is not None and getattr(state, "name", str(state)) in (
            "CLOSED", "CLOSING")

    async def reconnect(self):
        """Close the current socket (if any) and connect again, in place."""
        if not self.url:
            raise ChargeFuzzError(
                "cannot reconnect: client was not created via OCPPClient.connect")
        await self.close()
        fresh = await OCPPClient.connect(
            self.url, self.station_id, timeout=self.timeout,
            retries=self.retries, allow_remote=self.allow_remote)
        self.websocket = fresh.websocket
        logger.info("reconnected station=%s url=%s", self.station_id, self.url)
        return self

    async def call(self, action, payload, timeout=None):
        """Send an OCPP CALL and wait for its matching CALLRESULT/CALLERROR.

        Malformed frames (binary, non-JSON, non-list, wrong id, server-
        initiated CALLs) are skipped until the deadline. Raises
        ``CallTimeoutError`` on deadline, ``ConnectionClosedError`` if the
        server disconnects mid-call or the send fails.
        """
        timeout = self.timeout if timeout is None else timeout
        msg_id = uuid4().hex
        try:
            message = json.dumps([2, msg_id, action, payload])
        except (TypeError, ValueError) as exc:
            raise ChargeFuzzError(f"payload not JSON-serializable: {exc}") from exc
        try:
            await self.websocket.send(message)
        except (ConnectionClosed, OSError, WebSocketException) as exc:
            raise ConnectionClosedError(
                f"connection lost sending {action}: {type(exc).__name__}: {exc}"
            ) from exc
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise CallTimeoutError(
                    f"OCPP call {action} timed out after {timeout}s")
            try:
                raw = await asyncio.wait_for(self.websocket.recv(), remaining)
            except asyncio.TimeoutError:
                raise CallTimeoutError(
                    f"OCPP call {action} timed out after {timeout}s") from None
            except (ConnectionClosed, OSError, WebSocketException) as exc:
                raise ConnectionClosedError(
                    f"server disconnected during {action}: "
                    f"{type(exc).__name__}: {exc}") from exc
            if isinstance(raw, (bytes, bytearray)):
                logger.warning("ignoring binary frame (%d bytes) during %s",
                               len(raw), action)
                continue
            try:
                data = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
                logger.warning("ignoring non-JSON frame during %s: %.80r",
                               action, raw)
                continue
            if not isinstance(data, list) or len(data) < 2:
                logger.warning("ignoring non-OCPP frame during %s: %.80r",
                               action, data)
                continue
            if data[1] != msg_id:
                logger.debug("ignoring frame for other id %r during %s",
                             data[1], action)
                continue
            logger.debug("%s reply: %.200r", action, data)
            return data

    async def close(self):
        ws, self.websocket = self.websocket, None
        if ws is None:
            return
        try:
            await ws.close()
        except Exception as exc:  # closing a dead socket must not raise
            logger.warning("error closing websocket for %s: %s",
                           self.station_id, exc)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()


async def serve_csms(host, port, csms):
    """Serve a MockCSMS-shaped object on localhost. Returns the server."""
    assert_local_url(f"ws://[{host}]:{port}" if ":" in host else f"ws://{host}:{port}")

    async def handler(websocket):
        path = getattr(websocket, "path", None)
        if not path and hasattr(websocket, "request"):
            path = getattr(websocket.request, "path", None)
        if not path:
            path = getattr(websocket, "raw_path", b"").decode("utf-8", errors="ignore")
        station_id = path.rstrip("/").split("/")[-1] if path else "unknown"
        logger.info("station connected: %s", station_id)
        try:
            if hasattr(csms, "connect") and callable(csms.connect):
                accepted = csms.connect(station_id)
                if asyncio.iscoroutine(accepted):
                    accepted = await accepted
                if accepted is False:
                    await websocket.close(1008, "Connection rejected")
                    return
            async for raw in websocket:
                try:
                    msg = json.loads(raw)
                    if not isinstance(msg, list) or len(msg) < 2:
                        raise ValueError("not an OCPP-J array")
                except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
                    logger.warning("malformed frame from %s: %.80r", station_id, raw)
                    await websocket.send(json.dumps(
                        [4, "unknown", "FormationViolation", "invalid JSON", {}]))
                    continue
                try:
                    reply = csms.handle(station_id, msg)
                    if asyncio.iscoroutine(reply):
                        reply = await reply
                except Exception as exc:
                    logger.warning("CSMS handler error for %s: %s: %s",
                                   station_id, type(exc).__name__, exc)
                    reply = [4, msg[1], "InternalError", str(exc), {}]
                if reply is not None:
                    await websocket.send(json.dumps(reply))
        except ConnectionClosed:
            logger.info("station disconnected abruptly: %s", station_id)
        finally:
            if hasattr(csms, "disconnect") and callable(csms.disconnect):
                try:
                    disc = csms.disconnect(station_id)
                    if asyncio.iscoroutine(disc):
                        await disc
                except Exception as exc:
                    logger.warning("disconnect hook error for %s: %s",
                                   station_id, exc)

    server = await websockets.serve(
        handler, host, port, subprotocols=["ocpp1.6"],
        max_size=MAX_FRAME_SIZE)
    return server


if __name__ == "__main__":
    async def _selftest():
        class DummyCSMS:
            def connect(self, station_id):
                return True

            def handle(self, station_id, msg):
                if isinstance(msg, list) and len(msg) >= 4 and msg[2] == "BootNotification":
                    return [3, msg[1], {"status": "Accepted",
                                        "currentTime": "2023-01-01T00:00:00Z",
                                        "interval": 300}]
                return [3, msg[1], {}]

            def disconnect(self, station_id):
                pass

        server = await serve_csms("127.0.0.1", 0, DummyCSMS())
        port = server.sockets[0].getsockname()[1]
        async with await OCPPClient.connect(f"ws://127.0.0.1:{port}", "test-station") as client:
            resp = await client.call(
                "BootNotification",
                {"chargePointModel": "ModelX", "chargePointVendor": "VendorY"})
            assert resp[0] == 3 and resp[2]["status"] == "Accepted"
        server.close()
        await server.wait_closed()
        print("PASS")

    asyncio.run(_selftest())
