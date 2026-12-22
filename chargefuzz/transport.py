import asyncio
import json
import logging
from urllib.parse import urlparse
from uuid import uuid4
import websockets

logger = logging.getLogger("chargefuzz.transport")

def assert_local_url(url):
    parsed = urlparse(url)
    hostname = parsed.hostname
    if hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(f"URL must be local (localhost, 127.0.0.1, ::1), got: {hostname}")

class OCPPClient:
    def __init__(self, websocket, station_id):
        self.websocket = websocket
        self.station_id = station_id

    @classmethod
    async def connect(cls, url, station_id):
        assert_local_url(url)
        full_url = f"{url.rstrip('/')}/{station_id}"
        websocket = await websockets.connect(full_url, subprotocols=["ocpp1.6"])
        return cls(websocket, station_id)

    async def call(self, action, payload, timeout=5.0):
        msg_id = uuid4().hex
        message = json.dumps([2, msg_id, action, payload])
        await self.websocket.send(message)
        
        async def _listen():
            async for raw in self.websocket:
                try:
                    data = json.loads(raw)
                    if isinstance(data, list) and len(data) >= 2 and data[1] == msg_id:
                        return data
                except json.JSONDecodeError:
                    continue

        try:
            return await asyncio.wait_for(_listen(), timeout=timeout)
        except asyncio.TimeoutError:
            raise TimeoutError(f"OCPP call {action} timed out after {timeout}s")

    async def close(self):
        await self.websocket.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

async def serve_csms(host, port, csms):
    async def handler(websocket):
        path = getattr(websocket, "path", None)
        if not path and hasattr(websocket, "request"):
            path = getattr(websocket.request, "path", None)
        if not path:
            path = getattr(websocket, "raw_path", b"").decode("utf-8", errors="ignore")
        
        station_id = path.rstrip("/").split("/")[-1] if path else "unknown"
        
        if hasattr(csms, "connect") and callable(csms.connect):
            if csms.connect(station_id) is False:
                await websocket.close(1008, "Connection rejected")
                return

        try:
            async for raw in websocket:
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    err_reply = [4, "unknown", "FormationViolation", "invalid JSON", {}]
                    await websocket.send(json.dumps(err_reply))
                    continue
                
                reply = csms.handle(station_id, msg)
                if inspect_is_awaitable := asyncio.iscoroutine(reply):
                    reply = await reply
                if reply is not None:
                    await websocket.send(json.dumps(reply))
        finally:
            if hasattr(csms, "disconnect") and callable(csms.disconnect):
                disc = csms.disconnect(station_id)
                if asyncio.iscoroutine(disc):
                    await disc

    server = await websockets.serve(handler, host, port, subprotocols=["ocpp1.6"])
    return server

if __name__ == "__main__":
    async def _selftest():
        class DummyCSMS:
            def connect(self, station_id):
                return True
            def handle(self, station_id, msg):
                if isinstance(msg, list) and len(msg) >= 4 and msg[2] == "BootNotification":
                    return [3, msg[1], {"status": "Accepted", "currentTime": "2023-01-01T00:00:00Z", "interval": 300}]
                return [3, msg[1], {}]
            def disconnect(self, station_id):
                pass

        csms = DummyCSMS()
        server = await serve_csms("127.0.0.1", 0, csms)
        port = server.sockets[0].getsockname()[1]
        
        async with await OCPPClient.connect(f"ws://127.0.0.1:{port}", "test-station") as client:
            resp = await client.call("BootNotification", {"chargePointModel": "ModelX", "chargePointVendor": "VendorY"})
            assert resp[0] == 3
            assert resp[2]["status"] == "Accepted"
            
        server.close()
        await server.wait_closed()
        print("PASS")

    asyncio.run(_selftest())
