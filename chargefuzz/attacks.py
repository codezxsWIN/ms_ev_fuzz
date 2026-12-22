import time
from . import messages
from .mock_csms import MockCSMS

ATTACKS = (
    "cross_station_stop",
    "station_impersonation",
    "session_displacement",
    "replay_stop",
    "idtag_enumeration",
    "billing_manipulation",
    "out_of_order_stop",
    "double_start",
    "malformed_payload",
)

def _is_callresult(resp):
    return isinstance(resp, list) and len(resp) >= 1 and resp[0] == 3

def _is_accepted(resp):
    if not _is_callresult(resp):
        return False
    payload = resp[2] if len(resp) > 2 else {}
    if isinstance(payload, dict):
        status = payload.get("status") or payload.get("idTagInfo", {}).get("status")
        if status in ("Accepted", "OK"):
            return True
    return False

def run_attacks(secure=True):
    results = []

    # 1. cross_station_stop
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    csms.connect("STATION-B")
    seq.append(["STATION-A", messages.boot_notification("STATION-A")])
    csms.handle("STATION-A", seq[-1][1])
    seq.append(["STATION-A", messages.start_transaction(1, "TAG-A", 0)])
    res_start = csms.handle("STATION-A", seq[-1][1])
    tx_id = res_start[2]["transactionId"] if _is_callresult(res_start) else 1
    seq.append(["STATION-B", messages.stop_transaction(tx_id, 100)])
    res_stop = csms.handle("STATION-B", seq[-1][1])
    succeeded = _is_callresult(res_stop)
    results.append({"attack": "cross_station_stop", "secure": secure, "succeeded": succeeded, "detail": f"Stop by B result: {res_stop}", "sequence": seq})

    # 2. station_impersonation
    csms = MockCSMS(secure)
    seq = []
    csms.connect("ATTACKER")
    seq.append(["ATTACKER", messages.boot_notification("STATION-A")])
    resp = csms.handle("ATTACKER", seq[-1][1])
    succeeded = _is_accepted(resp)
    results.append({"attack": "station_impersonation", "secure": secure, "succeeded": succeeded, "detail": f"BootResp: {resp}", "sequence": seq})

    # 3. session_displacement
    csms = MockCSMS(secure)
    seq = []
    c1 = csms.connect("STATION-A")
    seq.append(["STATION-A", "connect-1"])
    c2 = csms.connect("STATION-A")
    seq.append(["STATION-A", "connect-2"])
    succeeded = c2 and (not secure or c2) # if vulnerable, reconnect succeeds and displaces
    # Actually prompt says: "succeeded if second connect returns True (displaced)"
    succeeded = bool(c2)
    results.append({"attack": "session_displacement", "secure": secure, "succeeded": succeeded, "detail": f"c1={c1}, c2={c2}", "sequence": seq})

    # 4. replay_stop
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    seq.append(["STATION-A", messages.boot_notification("STATION-A")])
    csms.handle("STATION-A", seq[-1][1])
    seq.append(["STATION-A", messages.start_transaction(1, "TAG-A", 0)])
    res_start = csms.handle("STATION-A", seq[-1][1])
    tx_id = res_start[2]["transactionId"] if _is_callresult(res_start) else 1
    stop_msg = messages.stop_transaction(tx_id, 100)
    seq.append(["STATION-A", stop_msg])
    csms.handle("STATION-A", stop_msg)
    seq.append(["STATION-A", stop_msg])
    res_replay = csms.handle("STATION-A", stop_msg)
    succeeded = _is_callresult(res_replay)
    results.append({"attack": "replay_stop", "secure": secure, "succeeded": succeeded, "detail": f"Replay stop resp: {res_replay}", "sequence": seq})

    # 5. idtag_enumeration
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    succeeded = False
    for i in range(1, 21):
        tag = f"TAG-{i:04d}"
        msg = messages.authorize(tag)
        seq.append(["STATION-A", msg])
        resp = csms.handle("STATION-A", msg)
        if _is_accepted(resp):
            succeeded = True
            break
    results.append({"attack": "idtag_enumeration", "secure": secure, "succeeded": succeeded, "detail": f"Enumerated accepted status: {succeeded}", "sequence": seq[:5]})

    # 6. billing_manipulation
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    seq.append(["STATION-A", messages.boot_notification("STATION-A")])
    csms.handle("STATION-A", seq[-1][1])
    seq.append(["STATION-A", messages.start_transaction(1, "TAG-A", 1000)])
    res_start = csms.handle("STATION-A", seq[-1][1])
    tx_id = res_start[2]["transactionId"] if _is_callresult(res_start) else 1
    seq.append(["STATION-A", messages.stop_transaction(tx_id, -5000)])
    res_stop = csms.handle("STATION-A", seq[-1][1])
    succeeded = _is_callresult(res_stop)
    results.append({"attack": "billing_manipulation", "secure": secure, "succeeded": succeeded, "detail": f"Negative meter stop resp: {res_stop}", "sequence": seq})

    # 7. out_of_order_stop
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    seq.append(["STATION-A", messages.stop_transaction(424242, 100)])
    resp = csms.handle("STATION-A", seq[-1][1])
    succeeded = _is_callresult(resp)
    results.append({"attack": "out_of_order_stop", "secure": secure, "succeeded": succeeded, "detail": f"Stop unknown tx resp: {resp}", "sequence": seq})

    # 8. double_start
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    seq.append(["STATION-A", messages.boot_notification("STATION-A")])
    csms.handle("STATION-A", seq[-1][1])
    seq.append(["STATION-A", messages.start_transaction(1, "TAG-A", 0)])
    csms.handle("STATION-A", seq[-1][1])
    seq.append(["STATION-A", messages.start_transaction(1, "TAG-A", 10)])
    resp = csms.handle("STATION-A", seq[-1][1])
    succeeded = _is_callresult(resp)
    results.append({"attack": "double_start", "secure": secure, "succeeded": succeeded, "detail": f"Double start resp: {resp}", "sequence": seq})

    # 9. malformed_payload
    csms = MockCSMS(secure)
    seq = []
    csms.connect("STATION-A")
    succeeded = False
    malformed_msgs = [
        [2, "msg-1", "StopTransaction", {"transactionId": {"nested": "dict"}, "meterStop": 10, "idTag": "TAG-A"}],
        [2, "msg-2", "StartTransaction", {}],
        "garbage-string"
    ]
    for m in malformed_msgs:
        seq.append(["STATION-A", m])
        try:
            resp = csms.handle("STATION-A", m)
            if _is_callresult(resp):
                succeeded = True
        except Exception:
            succeeded = True
    results.append({"attack": "malformed_payload", "secure": secure, "succeeded": succeeded, "detail": f"Malformed handled/accepted: {succeeded}", "sequence": seq})

    return results

def run_all():
    return {
        "secure": run_attacks(True),
        "vulnerable": run_attacks(False)
    }

if __name__ == "__main__":
    all_res = run_all()
    print("Attack Results Table:")
    print(f"{'Attack':<25} | {'Secure':<8} | {'Vulnerable':<10}")
    print("-" * 50)
    sec_map = {r["attack"]: r["succeeded"] for r in all_res["secure"]}
    vul_map = {r["attack"]: r["succeeded"] for r in all_res["vulnerable"]}
    
    sec_all_false = True
    vul_succ_count = 0
    for atk in ATTACKS:
        s = sec_map.get(atk, False)
        v = vul_map.get(atk, False)
        if s:
            sec_all_false = False
        if v:
            vul_succ_count += 1
        print(f"{atk:<25} | {str(s):<8} | {str(v):<10}")

    assert sec_all_false, "Secure mock allowed some attacks!"
    assert vul_succ_count >= 6, f"Vulnerable mock only allowed {vul_succ_count} attacks (expected >= 6)."
    print("\nPASS")
