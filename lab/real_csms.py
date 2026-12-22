"""Real-target lab CSMS built on the mobilityhouse `ocpp` library
(the de-facto Python OCPP stack), following its central-system example
pattern: handlers accept and log, with no authorization binding -
which is exactly how the example ships. Localhost only."""
import asyncio, websockets
from datetime import datetime, timezone
from ocpp.routing import on
from ocpp.v16 import ChargePoint as CP, call_result
from ocpp.v16.enums import Action, AuthorizationStatus, RegistrationStatus

class ChargePoint(CP):
    tx_counter = 5000
    @on(Action.boot_notification)
    async def on_boot(self, charge_point_vendor, charge_point_model, **kw):
        return call_result.BootNotification(current_time=datetime.now(timezone.utc).isoformat(),
            interval=300, status=RegistrationStatus.accepted)
    @on(Action.authorize)
    async def on_auth(self, id_tag, **kw):
        return call_result.Authorize(id_tag_info={"status": AuthorizationStatus.accepted})
    @on(Action.start_transaction)
    async def on_start(self, connector_id, id_tag, meter_start, timestamp, **kw):
        ChargePoint.tx_counter += 1
        return call_result.StartTransaction(transaction_id=ChargePoint.tx_counter,
            id_tag_info={"status": AuthorizationStatus.accepted})
    @on(Action.stop_transaction)
    async def on_stop(self, meter_stop, timestamp, transaction_id, **kw):
        return call_result.StopTransaction(id_tag_info={"status": AuthorizationStatus.accepted})
    @on(Action.heartbeat)
    async def on_hb(self, **kw):
        return call_result.Heartbeat(current_time=datetime.now(timezone.utc).isoformat())
    @on(Action.meter_values)
    async def on_mv(self, connector_id, meter_value, **kw):
        return call_result.MeterValues()
    @on(Action.status_notification)
    async def on_status(self, connector_id, error_code, status, **kw):
        return call_result.StatusNotification()

async def on_connect(ws):
    try:
        cp_id = ws.request.path.strip("/")
        cp = ChargePoint(cp_id, ws)
        await cp.start()
    except Exception as e:
        print("connection ended:", type(e).__name__, e)

async def main():
    server = await websockets.serve(on_connect, "127.0.0.1", 8765, subprotocols=["ocpp1.6"])
    print("real CSMS (mobilityhouse ocpp) on ws://127.0.0.1:8765", flush=True)
    await server.wait_closed()

if __name__ == "__main__":
    asyncio.run(main())
