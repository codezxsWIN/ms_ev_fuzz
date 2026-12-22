"""Run the attack suite over a real WebSocket against a local CSMS URL.
Localhost only - enforced by transport.assert_local_url."""
import asyncio
from .transport import OCPPClient, assert_local_url


def _accepted(resp):
    return isinstance(resp, list) and resp and resp[0] == 3


def _status(resp):
    try:
        return resp[2].get("status") or resp[2].get("idTagInfo", {}).get("status")
    except Exception:
        return None


async def _run(url):
    assert_local_url(url)
    results = []

    async def client(sid):
        return await OCPPClient.connect(url, sid)

    # cross-station stop
    a, b = await client("STATION-A"), await client("STATION-B")
    await a.call("BootNotification", {"chargePointVendor": "ChargeFuzz", "chargePointModel": "Lab-1"})
    r = await a.call("StartTransaction", {"connectorId": 1, "idTag": "TAG-A", "meterStart": 0,
                                          "timestamp": "2026-12-22T00:00:00Z"})
    tx = r[2].get("transactionId") if _accepted(r) else None
    r2 = await b.call("StopTransaction", {"transactionId": tx, "meterStop": 100,
                                          "timestamp": "2026-12-22T01:00:00Z"}) if tx else None
    results.append({"attack": "cross_station_stop", "succeeded": bool(r2 and _accepted(r2)),
                    "detail": f"tx={tx} stop_resp={r2}"})
    # replay stop: A legitimately stops own tx first, then replays the stop
    if tx:
        await a.call("StopTransaction", {"transactionId": tx, "meterStop": 100,
                                         "timestamp": "2026-12-22T01:02:00Z"})
    r3 = await a.call("StopTransaction", {"transactionId": tx, "meterStop": 100,
                                          "timestamp": "2026-12-22T01:05:00Z"}) if tx else None
    results.append({"attack": "replay_stop", "succeeded": bool(r3 and _accepted(r3)),
                    "detail": f"resp={r3}"})
    # idTag enumeration
    hits = 0
    for i in range(1, 21):
        rr = await a.call("Authorize", {"idTag": f"TAG-{i:04d}"})
        if _accepted(rr) and _status(rr) == "Accepted":
            hits += 1
    results.append({"attack": "idtag_enumeration", "succeeded": hits > 0,
                    "detail": f"{hits}/20 guessed tags Accepted"})
    # billing manipulation
    r = await a.call("StartTransaction", {"connectorId": 2, "idTag": "TAG-A", "meterStart": 1000,
                                          "timestamp": "2026-12-22T02:00:00Z"})
    tx2 = r[2].get("transactionId") if _accepted(r) else None
    r4 = await a.call("StopTransaction", {"transactionId": tx2, "meterStop": -5000,
                                          "timestamp": "2026-12-22T03:00:00Z"}) if tx2 else None
    results.append({"attack": "billing_manipulation", "succeeded": bool(r4 and _accepted(r4)),
                    "detail": f"meterStop=-5000 resp={r4}"})
    # out-of-order stop
    r5 = await a.call("StopTransaction", {"transactionId": 424242, "meterStop": 10,
                                          "timestamp": "2026-12-22T03:00:00Z"})
    results.append({"attack": "out_of_order_stop", "succeeded": _accepted(r5), "detail": f"resp={r5}"})
    # malformed payload
    try:
        r6 = await a.call("StopTransaction", {"transactionId": {"bad": "dict"}, "meterStop": 10,
                                              "timestamp": "2026-12-22T03:00:00Z"})
        results.append({"attack": "malformed_payload", "succeeded": _accepted(r6), "detail": f"resp={r6}"})
    except Exception as e:
        results.append({"attack": "malformed_payload", "succeeded": True,
                        "detail": f"connection died: {type(e).__name__}: {e}"})
    await a.close(); await b.close()
    return results


def run_ws_attacks(url):
    return asyncio.run(_run(url))
