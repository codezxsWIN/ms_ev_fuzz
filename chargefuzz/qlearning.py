"""Sequence-level Q-learning guidance for ChargeFuzz (local mock lab only).

Unlike the UCB bandit (bandit.py), which values each message template in
isolation, this agent values (state, action) pairs: the same template is
worth different amounts depending on the session phase it is sent in
(e.g. stop_other only pays off once the other station has an open
transaction). State is derived from the tracked session:

    (phase, other_open, replayable)
    phase in idle / booted / authorized / charging / stopped

Reward: -0.01 per step, +1 for a newly covered
(state, action, response-class) transition, +10 per invariant
violation (finding). Epsilon-greedy with decay, seeded RNG.

Drafted by a free worker model (Gemini Flash-Lite after a Groq 429);
overseer fixes: response unpacking, finding-reward ordering,
malformed-stop construction, phase derivation, finding sequences.
"""
import random

from .mock_csms import MockCSMS
from .messages import (
    boot_notification,
    authorize,
    start_transaction,
    stop_transaction,
    meter_values,
    heartbeat,
)

ACTIONS = (
    "boot",
    "authorize_good",
    "authorize_bad",
    "start",
    "start_bad_tag",
    "start_other",
    "stop_own",
    "stop_other",
    "meter",
    "heartbeat",
    "replay_stop",
    "malformed_stop",
)

CALLRESULT = 3
CALLERROR = 4
STATION_A = "STATION-A"
STATION_B = "STATION-B"
VALID_TAG = "TAG-A"
BAD_TAG = "TAG-BAD"


class QLearningAgent:
    def __init__(self, actions=ACTIONS, alpha=0.2, gamma=0.9, epsilon=1.0,
                 epsilon_min=0.05, epsilon_decay=0.995, seed=0):
        self.actions = tuple(actions)
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = epsilon_min
        self.epsilon_decay = epsilon_decay
        self.rng = random.Random(seed)
        self.q = {}

    def select(self, state):
        if self.rng.random() < self.epsilon:
            return self.rng.choice(self.actions)
        best_q = max(self.q.get((state, a), 0.0) for a in self.actions)
        best = [a for a in self.actions
                if self.q.get((state, a), 0.0) == best_q]
        return self.rng.choice(best)

    def update(self, state, action, reward, next_state):
        current = self.q.get((state, action), 0.0)
        best_next = max(self.q.get((next_state, a), 0.0) for a in self.actions)
        self.q[(state, action)] = current + self.alpha * (
            reward + self.gamma * best_next - current)
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)


def _response_class(resp):
    if resp[0] == CALLRESULT:
        payload = resp[2] if isinstance(resp[2], dict) else {}
        status = (payload.get("status")
                  or (payload.get("idTagInfo") or {}).get("status")
                  or "ok")
        return f"result:{status}"
    if resp[0] == CALLERROR:
        return f"error:{resp[2]}"
    return "result:ok"


def run_qlearning_campaign(secure=True, seed=0, budget=200):
    csms = MockCSMS(secure=secure)
    agent = QLearningAgent(seed=seed)

    booted = False
    authorized = False
    stopped_ever = False
    open_tx = {STATION_A: set(), STATION_B: set()}
    last_stopped = None

    findings = []
    coverage = set()
    coverage_curve = []
    actions_covered = set()
    first_bug_step = None

    def state():
        if open_tx[STATION_A]:
            phase = "charging"
        elif stopped_ever:
            phase = "stopped"
        elif authorized:
            phase = "authorized"
        elif booted:
            phase = "booted"
        else:
            phase = "idle"
        return (phase, bool(open_tx[STATION_B]), last_stopped is not None)

    for step in range(1, budget + 1):
        s = state()
        action = agent.select(s)
        actions_covered.add(action)
        findings_before = len(findings)

        # Build the message; stop templates without a suitable open/stopped
        # transaction are local no-ops (step consumed, nothing sent), so an
        # accepted unknown-tx stop can never masquerade as a cross-station
        # or replay finding.
        msg = None
        station = STATION_A
        target_tx = None
        if action == "boot":
            msg = boot_notification(STATION_A)
        elif action == "authorize_good":
            msg = authorize(VALID_TAG)
        elif action == "authorize_bad":
            msg = authorize(BAD_TAG)
        elif action == "start":
            msg = start_transaction(1, VALID_TAG, 0)
        elif action == "start_bad_tag":
            msg = start_transaction(1, BAD_TAG, 0)
        elif action == "start_other":
            station = STATION_B
            msg = start_transaction(1, VALID_TAG, 0)
        elif action == "stop_own" and open_tx[STATION_A]:
            target_tx = min(open_tx[STATION_A])
            msg = stop_transaction(target_tx, 100)
        elif action == "stop_other" and open_tx[STATION_B]:
            target_tx = min(open_tx[STATION_B])
            msg = stop_transaction(target_tx, 100)
        elif action == "meter":
            tx_id = min(open_tx[STATION_A]) if open_tx[STATION_A] else 0
            msg = meter_values(1, tx_id, 50)
        elif action == "heartbeat":
            msg = heartbeat()
        elif action == "replay_stop" and last_stopped is not None:
            target_tx = last_stopped
            msg = stop_transaction(target_tx, 200)
        elif action == "malformed_stop":
            # Built by hand: messages.stop_transaction() int()s the id.
            msg = [2, "malformed", "StopTransaction",
                   {"transactionId": {"bad": "dict"}, "meterStop": 100}]

        if msg is None:
            resp_class = "precondition_missing"
        else:
            resp = csms.handle(station, msg)
            resp_class = _response_class(resp)
            accepted = resp[0] == CALLRESULT
            payload = resp[2] if accepted and isinstance(resp[2], dict) else {}
            tag_status = (payload.get("idTagInfo") or {}).get("status")

            def add_finding(kind, detail):
                nonlocal first_bug_step
                if first_bug_step is None:
                    first_bug_step = step
                findings.append({"kind": kind, "step": step,
                                 "detail": detail, "sequence": [action]})

            if action == "boot" and accepted:
                booted = True
            elif action == "authorize_good" and tag_status == "Accepted":
                authorized = True
            elif action == "authorize_bad" and tag_status == "Accepted":
                add_finding("invalid_tag_authorized",
                            "CSMS authorized an invalid idTag")
            elif action in ("start", "start_bad_tag", "start_other") and accepted:
                tx_id = payload.get("transactionId") or 0
                if tx_id > 0:
                    open_tx[station].add(tx_id)
                    if action == "start":
                        authorized = True
                    elif action == "start_bad_tag":
                        add_finding("invalid_tag_start",
                                    f"Invalid idTag started transaction {tx_id}")
            elif action in ("stop_own", "stop_other") and accepted:
                owner = STATION_A if action == "stop_own" else STATION_B
                open_tx[owner].discard(target_tx)
                last_stopped = target_tx
                stopped_ever = True
                if action == "stop_other":
                    add_finding(
                        "cross_station_stop",
                        f"{STATION_A} stopped {STATION_B}'s transaction {target_tx}")
            elif action == "replay_stop" and accepted:
                add_finding(
                    "replay_stop_accepted",
                    f"Replay stop of already-stopped transaction {target_tx} accepted")

        transition = (s, action, resp_class)
        new_coverage = transition not in coverage
        coverage.add(transition)

        reward = -0.01
        if new_coverage:
            reward += 1.0
        if len(findings) > findings_before:
            reward += 10.0
        agent.update(s, action, reward, state())

        if step % 10 == 0:
            coverage_curve.append(len(coverage))

    return {
        "strategy": "qlearning",
        "secure": secure,
        "seed": seed,
        "budget": budget,
        "steps": budget,
        "findings": findings,
        "actions_covered": sorted(actions_covered),
        "first_bug_step": first_bug_step,
        "coverage_transitions": len(coverage),
        "coverage_curve": coverage_curve,
        "epsilon_final": agent.epsilon,
        "q_table_size": len(agent.q),
    }


if __name__ == "__main__":
    vuln = run_qlearning_campaign(secure=False, seed=0, budget=200)
    assert vuln["findings"], "vulnerable target should yield >=1 finding"
    sec = run_qlearning_campaign(secure=True, seed=0, budget=200)
    assert not sec["findings"], f"secure target must be clean: {sec['findings']}"
    print("PASS", len(vuln["findings"]), "findings, first at",
          vuln["first_bug_step"], ", coverage", vuln["coverage_transitions"])
