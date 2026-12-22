import sys, os, random
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from chargefuzz import messages, mutations
from chargefuzz.oracle import InvariantOracle
from chargefuzz.mock_csms import MockCSMS

def test_cross_station_blocked_secure_allowed_vuln():
    for secure, expected in [(True, 4), (False, 3)]:
        csms = MockCSMS(secure=secure)
        r = csms.handle("STATION-A", messages.start_transaction(1, "TAG1", 0))
        tx = r[2]["transactionId"]
        r2 = csms.handle("STATION-B", messages.stop_transaction(tx, 100))
        assert r2[0] == expected

def test_oracle_and_mutations():
    o = InvariantOracle()
    assert o.check_auth_binding("A", "B", "StopTransaction")
    assert not o.check_auth_binding("A", "A", "StopTransaction")
    m = mutations.mutate_payload({"a": 1}, random.Random(1))
    assert isinstance(m, dict)
