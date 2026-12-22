import random
import math
from .mock_csms import MockCSMS
from .messages import (
    boot_notification, authorize, start_transaction,
    stop_transaction, meter_values, heartbeat
)

TEMPLATES = (
    "boot", "authorize_valid", "authorize_guess", "start",
    "stop_own", "stop_other", "meter", "heartbeat",
    "malformed_stop", "replay_stop"
)

CALLRESULT = 3
CALLERROR = 4

class UCBBandit:
    def __init__(self, arms, c=1.4):
        self.arms = list(arms)
        self.c = c
        self.counts = {a: 0 for a in arms}
        self.rewards = {a: 0.0 for a in arms}
        self.total_pulls = 0
        self._unplayed = list(arms)

    def select(self, rng):
        if self._unplayed:
            arm = rng.choice(self._unplayed)
            self._unplayed.remove(arm)
            return arm
        best_val = -1
        best_arm = None
        for arm in self.arms:
            n = self.counts[arm]
            if n == 0:
                val = float('inf')
            else:
                avg = self.rewards[arm] / n
                val = avg + self.c * math.sqrt(math.log(self.total_pulls) / n)
            if val > best_val:
                best_val = val
                best_arm = arm
        return best_arm

    def update(self, arm, reward):
        self.counts[arm] += 1
        self.rewards[arm] += reward
        self.total_pulls += 1


def run_bandit_campaign(secure=True, seed=0, budget=200):
    rng = random.Random(seed)
    csms = MockCSMS(secure=secure)
    bandit = UCBBandit(TEMPLATES)

    stations = ["STATION-A", "STATION-B"]
    open_tx = {s: set() for s in stations}
    last_stopped = {s: None for s in stations}
    valid_tag = "TAG-A"  # overseer fix: must be a tag secure mock accepts

    steps = 0
    findings = []
    actions_covered = set()
    first_bug_step = None
    arm_pulls = {a: 0 for a in TEMPLATES}

    for step in range(1, budget + 1):
        arm = bandit.select(rng)
        arm_pulls[arm] += 1
        steps += 1
        actions_covered.add(arm)

        station = rng.choice(stations)
        other = "STATION-B" if station == "STATION-A" else "STATION-A"
        tx_id = None
        reward = 0.0
        finding = None

        if arm == "boot":
            msg = boot_notification(station)
            resp = csms.handle(station, msg)
        elif arm == "authorize_valid":
            msg = authorize(valid_tag)
            resp = csms.handle(station, msg)
        elif arm == "authorize_guess":
            tag = f"TAG-{rng.randint(100,999)}"
            msg = authorize(tag)
            resp = csms.handle(station, msg)
        elif arm == "start":
            if open_tx[station]:
                tx_id = rng.choice(list(open_tx[station]))
                msg = meter_values(1, tx_id, rng.randint(0, 1000))
                resp = csms.handle(station, msg)
            else:
                meter = rng.randint(0, 100)
                msg = start_transaction(1, valid_tag, meter)
                resp = csms.handle(station, msg)
                if resp[0] == CALLRESULT:
                    tx_id = resp[2].get("transactionId")
                    if tx_id:
                        open_tx[station].add(tx_id)
        elif arm == "stop_own":
            if open_tx[station]:
                tx_id = rng.choice(list(open_tx[station]))
                meter = rng.randint(100, 200)
                msg = stop_transaction(tx_id, meter)
                resp = csms.handle(station, msg)
                if resp[0] == CALLRESULT:
                    open_tx[station].discard(tx_id)
                    last_stopped[station] = tx_id
            else:
                resp = [CALLERROR, "0", "No open transaction"]
        elif arm == "stop_other":
            if open_tx[other]:
                tx_id = rng.choice(list(open_tx[other]))
            else:
                tx_id = rng.randint(9000,9999)
            meter = rng.randint(100, 200)
            msg = stop_transaction(tx_id, meter)
            resp = csms.handle(station, msg)
            if resp[0] == CALLRESULT and open_tx[other] and tx_id in open_tx[other]:
                finding = {
                    "kind": "cross_station_stop_accepted",
                    "step": step,
                    "detail": f"{station} stopped {other}'s transaction {tx_id}",
                    "sequence": [arm]
                }
                reward = 1.0
                if first_bug_step is None:
                    first_bug_step = step
            elif resp[0] == CALLRESULT:
                reward = 0.01
            else:
                reward = 0.0
        elif arm == "meter":
            if open_tx[station]:
                tx_id = rng.choice(list(open_tx[station]))
                msg = meter_values(1, tx_id, rng.randint(0, 1000))
                resp = csms.handle(station, msg)
            else:
                resp = [CALLERROR, "0", "No open transaction"]
        elif arm == "heartbeat":
            msg = heartbeat()
            resp = csms.handle(station, msg)
        elif arm == "malformed_stop":
            tx_id = rng.randint(9000,9999)
            msg = [2, "malformed", "StopTransaction", {"transactionId": {"bad": "dict"}, "meterStop": 100}]
            resp = csms.handle(station, msg)
        elif arm == "replay_stop":
            tx_id = last_stopped[station] or last_stopped[other]
            meter = rng.randint(100, 200)
            if tx_id is None:
                resp = csms.handle(station, heartbeat())
            else:
                msg = stop_transaction(tx_id, meter)
                resp = csms.handle(station, msg)
            if tx_id is not None and resp[0] == CALLRESULT:
                finding = {
                    "kind": "replay_stop_accepted",
                    "step": step,
                    "detail": f"Replay stop of already-stopped transaction {tx_id} accepted",
                    "sequence": [arm]
                }
                reward = 1.0
                if first_bug_step is None:
                    first_bug_step = step
            else:
                reward = 0.0
        else:
            resp = [CALLERROR, "0", "Unknown template"]

        if finding:
            findings.append(finding)
            reward = 1.0
        elif False:
            reward = 0.2
        elif resp[0] == CALLRESULT:
            reward = 0.01
        else:
            reward = 0.0

        bandit.update(arm, reward)

    return {
        "strategy": "bandit",
        "secure": secure,
        "seed": seed,
        "budget": budget,
        "steps": steps,
        "findings": findings,
        "actions_covered": sorted(actions_covered),
        "first_bug_step": first_bug_step,
        "arm_pulls": arm_pulls
    }


if __name__ == "__main__":
    vuln = run_bandit_campaign(secure=False, seed=0, budget=200)
    assert vuln["findings"], f"Vulnerable mode should find >=1 bug, got {vuln['findings']}"
    sec = run_bandit_campaign(secure=True, seed=0, budget=200)
    assert not sec["findings"], f"Secure mode should find 0 bugs, got {sec['findings']}"
    print("PASS")
