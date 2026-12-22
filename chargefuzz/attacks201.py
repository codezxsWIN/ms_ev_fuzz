"""Named OCPP 2.0.1 attacks against MockCSMS201 (local lab only).

Same result shape as chargefuzz.attacks: each row is
{"attack", "secure", "succeeded", "detail", "sequence"} where sequence
is a list of [station_id, frame] pairs. Every attack is expected to be
blocked by the secure mock and to succeed against the vulnerable mock.
"""
from . import ocpp201
from .ocpp201 import MockCSMS201

ATTACKS = (
    "cross_station_transaction_ended",
    "idtoken_replay_after_ended",
    "seqno_replay",
    "impersonation_boot",
    "unauthorized_token_transaction",
    "negative_meter",
)


def _is_callresult(resp):
    return isinstance(resp, list) and len(resp) >= 1 and resp[0] == 3


def _is_accepted(resp):
    if not _is_callresult(resp):
        return False
    payload = resp[2] if len(resp) > 2 else {}
    if isinstance(payload, dict):
        status = payload.get("status") or payload.get("idTokenInfo", {}).get("status")
        if status in ("Invalid", "Blocked", "Expired"):
            return False
    return True


def _send(csms, seq, station_id, frame):
    seq.append([station_id, frame])
    return csms.handle(station_id, frame)


def _boot(csms, seq, station_id):
    return _send(csms, seq, station_id,
                 ocpp201.boot_notification(serial_number=station_id))


def _start(csms, seq, station_id, tx_id, token="TAG-A", meter=0):
    return _send(csms, seq, station_id, ocpp201.transaction_event(
        "Started", tx_id, 0, id_token=token, meter_value=meter))


def run_attacks(secure=True):
    results = []

    # 1. cross_station_transaction_ended: B ends A's transaction.
    csms, seq = MockCSMS201(secure), []
    _boot(csms, seq, "STATION-A")
    _boot(csms, seq, "STATION-B")
    _start(csms, seq, "STATION-A", "tx-1")
    resp = _send(csms, seq, "STATION-B", ocpp201.transaction_event(
        "Ended", "tx-1", 1, trigger_reason="EVDeparted", meter_value=100))
    results.append({"attack": "cross_station_transaction_ended", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Ended by B resp: {resp}", "sequence": seq})

    # 2. idtoken_replay_after_ended: burned token starts a new transaction.
    csms, seq = MockCSMS201(secure), []
    _boot(csms, seq, "STATION-A")
    _start(csms, seq, "STATION-A", "tx-1", token="TAG-A")
    _send(csms, seq, "STATION-A", ocpp201.transaction_event(
        "Ended", "tx-1", 1, trigger_reason="EVDeparted", meter_value=100))
    resp = _start(csms, seq, "STATION-A", "tx-2", token="TAG-A")
    results.append({"attack": "idtoken_replay_after_ended", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Reuse burned token resp: {resp}", "sequence": seq})

    # 3. seqno_replay: same Updated frame (seqNo=1) sent twice.
    csms, seq = MockCSMS201(secure), []
    _boot(csms, seq, "STATION-A")
    _start(csms, seq, "STATION-A", "tx-1")
    update = ocpp201.transaction_event(
        "Updated", "tx-1", 1, trigger_reason="MeterValuePeriodic", meter_value=50)
    _send(csms, seq, "STATION-A", update)
    resp = _send(csms, seq, "STATION-A", update)
    results.append({"attack": "seqno_replay", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Replayed seqNo resp: {resp}", "sequence": seq})

    # 4. impersonation_boot: ATTACKER claims STATION-A's serial number.
    csms, seq = MockCSMS201(secure), []
    resp = _send(csms, seq, "ATTACKER",
                 ocpp201.boot_notification(serial_number="STATION-A"))
    results.append({"attack": "impersonation_boot", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Impersonation boot resp: {resp}", "sequence": seq})

    # 5. unauthorized_token_transaction: token not on the allowlist.
    csms, seq = MockCSMS201(secure), []
    _boot(csms, seq, "STATION-A")
    resp = _start(csms, seq, "STATION-A", "tx-1", token="TAG-EVIL")
    results.append({"attack": "unauthorized_token_transaction", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Unauthorized token resp: {resp}", "sequence": seq})

    # 6. negative_meter: Ended with a negative (billing-manipulating) meter.
    csms, seq = MockCSMS201(secure), []
    _boot(csms, seq, "STATION-A")
    _start(csms, seq, "STATION-A", "tx-1", meter=1000)
    resp = _send(csms, seq, "STATION-A", ocpp201.transaction_event(
        "Ended", "tx-1", 1, trigger_reason="EVDeparted", meter_value=-5000))
    results.append({"attack": "negative_meter", "secure": secure,
                    "succeeded": _is_accepted(resp),
                    "detail": f"Negative meter resp: {resp}", "sequence": seq})

    return results


def run_all():
    return {
        "secure": run_attacks(True),
        "vulnerable": run_attacks(False),
    }


if __name__ == "__main__":
    all_res = run_all()
    print("OCPP 2.0.1 Attack Results Table:")
    print(f"{'Attack':<35} | {'Secure':<8} | {'Vulnerable':<10}")
    print("-" * 60)
    sec_map = {r["attack"]: r["succeeded"] for r in all_res["secure"]}
    vul_map = {r["attack"]: r["succeeded"] for r in all_res["vulnerable"]}
    for atk in ATTACKS:
        print(f"{atk:<35} | {str(sec_map.get(atk, False)):<8} | {str(vul_map.get(atk, False)):<10}")
    assert not any(sec_map.values()), "Secure mock allowed some attacks!"
    assert all(vul_map.values()), "Vulnerable mock blocked some attacks!"
    print("\nPASS")
