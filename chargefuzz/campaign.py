# campaign.py
import json
import random
from . import messages, mutations
from .mock_csms import MockCSMS
from .oracle import InvariantOracle

STRATEGIES = ("random", "mutation", "auth-binding", "bandit")


def replay(finding, secure):
    """Replay a finding on a fresh mock. Transaction ids are remapped:
    a fresh server assigns its own ids, so later messages referencing the
    original id are rewritten to the id the replay actually created."""
    import copy
    csms = MockCSMS(secure=secure)
    id_map = {}
    resp = None
    for station_id, msg in finding.get("sequence", []):
        msg = copy.deepcopy(msg)
        payload = msg[3] if len(msg) > 3 and isinstance(msg[3], dict) else {}
        if payload.get("transactionId") in id_map:
            payload["transactionId"] = id_map[payload["transactionId"]]
        resp = csms.handle(station_id, msg)
        if msg[2] == "StartTransaction" and resp and resp[0] == 3:
            # original sequence may not record the created id; map by order:
            # any later stop referencing an unknown id maps to this tx.
            created = resp[2].get("transactionId")
            # map created id to the next distinct original id referenced
            # later in the sequence (order-preserving, multi-tx safe)
            for _st, later in finding.get("sequence", []):
                lp = later[3] if len(later) > 3 and isinstance(later[3], dict) else {}
                oid = lp.get("transactionId")
                if isinstance(oid, int) and oid not in id_map and oid != created:
                    id_map[oid] = created
                    break
    return bool(resp and resp[0] == 3)


def run_campaign(strategy, secure=True, seed=0, budget=200):
    if strategy not in STRATEGIES:
        raise ValueError(f"Unknown strategy: {strategy}")
    if strategy == "bandit":
        from .bandit import run_bandit_campaign
        return run_bandit_campaign(secure=secure, seed=seed, budget=budget)

    rng = random.Random(seed)
    csms = MockCSMS(secure=secure)
    oracle = InvariantOracle()

    findings = []
    actions_covered = set()
    steps = 0
    first_bug_step = None
    tx_owners = {}
    tx_sequences = {}
    stations = ["STATION-A", "STATION-B"]

    def send(station_id, msg):
        nonlocal steps, actions_covered, first_bug_step
        steps += 1
        action = msg[2]
        actions_covered.add(action)
        resp = csms.handle(station_id, msg)
        return resp

    def add_finding(kind, step, detail, seq):
        if kind == "cross_station_stop" and seq:
            actor = seq[-1][0]
            owner = next((s for s, _ in seq if s != actor), actor)
            assert oracle.check_auth_binding(owner, actor, "StopTransaction")
        nonlocal first_bug_step
        if first_bug_step is None:
            first_bug_step = step
        findings.append({
            "kind": kind,
            "step": step,
            "detail": detail,
            "sequence": [[st, m] for st, m in seq]
        })

    while steps < budget and len(findings) < 5:
        if strategy == "auth-binding":
            sta_a = "STATION-A"
            sta_b = "STATION-B"
            if steps + 3 > budget:
                break
            boot_msg = messages.boot_notification(sta_a)
            seq_a = [(sta_a, boot_msg)]
            send(sta_a, boot_msg)
            start_msg = messages.start_transaction(1, "TAG-A", 0)
            seq_a.append((sta_a, start_msg))
            resp_start = send(sta_a, start_msg)
            if resp_start and resp_start[0] == 3:
                tx_id = resp_start[2].get("transactionId")
                stop_msg = messages.stop_transaction(tx_id, 0)
                seq_b = seq_a + [(sta_b, stop_msg)]
                resp_stop = send(sta_b, stop_msg)

                if resp_stop and resp_stop[0] == 3:
                    add_finding("cross_station_stop", steps, "Station B stopped Station A's transaction", seq_b)

        elif strategy in ("random", "mutation"):
            station = rng.choice(stations)
            action_choice = rng.choice([
                "boot", "auth", "start", "stop", "meter", "heartbeat"
            ])

            if action_choice == "boot":
                msg = messages.boot_notification(f"STATION-{rng.randint(1, 100)}")
                seq = [(station, msg)]
                resp = send(station, msg)

            elif action_choice == "auth":
                msg = messages.authorize("TAG-123")
                seq = [(station, msg)]
                resp = send(station, msg)

            elif action_choice == "start":
                connector = rng.randint(1, 4)
                tag = f"TAG-{rng.randint(1, 50)}"
                meter = rng.randint(0, 1000)
                if strategy == "mutation":
                    payload = mutations.mutate_payload({"connectorId": connector, "idTag": tag, "meterStart": meter}, rng)
                else:
                    payload = {"connectorId": connector, "idTag": tag, "meterStart": meter}
                msg = [2, f"start_{steps}", "StartTransaction", payload] if strategy == "mutation" else messages.start_transaction(connector, tag, meter)
                seq = [(station, msg)]
                resp = send(station, msg)
                if resp and resp[0] == 3:
                    tx_id = resp[2].get("transactionId")
                    if tx_id:
                        tx_owners[tx_id] = station
                        tx_sequences[tx_id] = list(seq)

            elif action_choice == "stop":
                tx_id = rng.randint(1001, 1010)
                meter = rng.randint(0, 1000)
                if strategy == "mutation":
                    payload = mutations.mutate_payload({"transactionId": tx_id, "meterStop": meter}, rng)
                    try:
                        tx_val = int(payload.get("transactionId", -1))
                    except (ValueError, TypeError):
                        tx_val = -1
                else:
                    tx_val = tx_id
                    payload = {"transactionId": tx_id, "meterStop": meter}
                
                msg = [2, f"stop_{steps}", "StopTransaction", payload] if strategy == "mutation" else messages.stop_transaction(tx_id, meter)
                seq = [(station, msg)]
                resp = send(station, msg)

                if resp and resp[0] == 3:
                    if tx_val in tx_owners and tx_owners[tx_val] != station:
                        add_finding("cross_station_stop", steps, f"Station {station} stopped tx {tx_val} owned by {tx_owners[tx_val]}", tx_sequences.get(tx_val, []) + seq)
                    elif tx_val not in tx_owners:
                        add_finding("unknown_tx_stop", steps, f"Station {station} stopped unknown tx {tx_val}", seq)

            elif action_choice == "meter":
                connector = rng.randint(1, 4)
                tx_id = rng.randint(1001, 1010)
                value = rng.randint(0, 1000)
                if strategy == "mutation":
                    payload = mutations.mutate_payload({"connectorId": connector, "transactionId": tx_id, "value": value}, rng)
                    msg = [2, f"meter_{steps}", "MeterValues", payload]
                else:
                    msg = messages.meter_values(connector, tx_id, value)
                seq = [(station, msg)]
                send(station, msg)

            elif action_choice == "heartbeat":
                msg = messages.heartbeat()
                seq = [(station, msg)]
                send(station, msg)

    return {
        "strategy": strategy,
        "secure": secure,
        "seed": seed,
        "budget": budget,
        "steps": steps,
        "findings": findings,
        "actions_covered": sorted(actions_covered),
        "first_bug_step": first_bug_step
    }


if __name__ == "__main__":
    r1 = run_campaign("auth-binding", secure=True, seed=0, budget=50)
    assert r1["steps"] <= 50, "Random secure should not exceed budget"
    assert r1["findings"] == [] or all(f["kind"] != "cross_station_stop" for f in r1["findings"]), "Secure mode should ideally not trigger cross-station stop, or it's a false positive in test setup"
    # Note: In strict secure mode, cross-station stops should be rejected. 
    # If the mock is perfectly secure, findings should be empty.
    assert r1["findings"] == [], "Secure auth-binding should find 0 cross-station stops"

    r2 = run_campaign("auth-binding", secure=False, seed=0, budget=50)
    assert len(r2["findings"]) >= 1, "Vulnerable mode should find cross-station stop"
    if r2["findings"]:
        assert replay(r2["findings"][0], secure=False) is True, "Replay should reproduce the bug"

    r3 = run_campaign("random", secure=True, seed=1, budget=100)
    assert r3["steps"] <= 100, "Random secure should not exceed budget"
    assert isinstance(r3, dict), "Result must be a dict"
