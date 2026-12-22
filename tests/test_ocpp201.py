import re

import pytest

from chargefuzz import ocpp201
from chargefuzz.attacks201 import ATTACKS, run_attacks
from chargefuzz.ocpp201 import MockCSMS201

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def assert_call(frame, action):
    assert isinstance(frame, list) and len(frame) == 4
    assert frame[0] == 2
    assert isinstance(frame[1], str) and frame[1]
    assert frame[2] == action
    assert isinstance(frame[3], dict)
    return frame[3]


# --- builders -------------------------------------------------------------

def test_boot_notification_shape():
    payload = assert_call(ocpp201.boot_notification(), "BootNotification")
    assert payload["chargingStation"] == {"model": "LabStation-1",
                                          "vendorName": "ChargeFuzz"}
    assert payload["reason"] == "PowerUp"
    payload = assert_call(
        ocpp201.boot_notification(model="M1", vendor_name="V1",
                                  reason="FirmwareUpdate", serial_number="STATION-A"),
        "BootNotification")
    assert payload["chargingStation"]["serialNumber"] == "STATION-A"
    assert payload["reason"] == "FirmwareUpdate"


def test_authorize_shape():
    payload = assert_call(ocpp201.authorize("TAG-A"), "Authorize")
    assert payload == {"idToken": {"idToken": "TAG-A", "type": "Central"}}
    payload = assert_call(ocpp201.authorize("04A1B2", token_type="ISO14443"),
                          "Authorize")
    assert payload["idToken"]["type"] == "ISO14443"


def test_transaction_event_shape():
    payload = assert_call(
        ocpp201.transaction_event("Started", "tx-1", 0, id_token="TAG-A",
                                  meter_value=0),
        "TransactionEvent")
    assert payload["eventType"] == "Started"
    assert TS_RE.match(payload["timestamp"])
    assert payload["triggerReason"] == "Authorized"
    assert payload["seqNo"] == 0
    assert payload["transactionInfo"] == {"transactionId": "tx-1"}
    assert payload["idToken"] == {"idToken": "TAG-A", "type": "Central"}
    assert payload["evse"] == {"id": 1, "connectorId": 1}
    sampled = payload["meterValue"][0]["sampledValue"][0]
    assert sampled["value"] == 0.0
    assert sampled["measurand"] == "Energy.Active.Import.Register"
    # int transaction ids are stringified (2.0.1 ids are strings)
    payload = assert_call(ocpp201.transaction_event("Ended", 42, 3),
                          "TransactionEvent")
    assert payload["transactionInfo"]["transactionId"] == "42"
    assert "idToken" not in payload and "meterValue" not in payload


def test_status_heartbeat_meter_values_shape():
    payload = assert_call(ocpp201.status_notification(2, 1, "Occupied"),
                          "StatusNotification")
    assert payload["evseId"] == 2 and payload["connectorId"] == 1
    assert payload["connectorStatus"] == "Occupied"
    assert TS_RE.match(payload["timestamp"])

    assert assert_call(ocpp201.heartbeat(), "Heartbeat") == {}

    payload = assert_call(ocpp201.meter_values(1, 123.5, transaction_id="tx-1"),
                          "MeterValues")
    assert payload["evseId"] == 1
    assert payload["transactionId"] == "tx-1"
    assert payload["meterValue"][0]["sampledValue"][0]["value"] == 123.5
    assert TS_RE.match(payload["meterValue"][0]["timestamp"])


def test_builder_uids_unique():
    uids = {ocpp201.heartbeat()[1] for _ in range(50)}
    assert len(uids) == 50


# --- happy path -----------------------------------------------------------

def test_happy_path_full_session_secure():
    csms = MockCSMS201(secure=True)
    assert csms.connect("STATION-A") is True

    resp = csms.handle("STATION-A",
                       ocpp201.boot_notification(serial_number="STATION-A"))
    assert resp[0] == 3 and resp[2]["status"] == "Accepted"
    assert TS_RE.match(resp[2]["currentTime"]) and resp[2]["interval"] == 300

    resp = csms.handle("STATION-A", ocpp201.status_notification(1, 1, "Available"))
    assert resp[0] == 3

    resp = csms.handle("STATION-A", ocpp201.authorize("TAG-A"))
    assert resp[0] == 3 and resp[2]["idTokenInfo"]["status"] == "Accepted"

    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Started", "tx-1", 0, id_token="TAG-A", meter_value=1000))
    assert resp[0] == 3 and resp[2]["idTokenInfo"]["status"] == "Accepted"

    resp = csms.handle("STATION-A", ocpp201.meter_values(1, 1250, "tx-1"))
    assert resp[0] == 3

    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Updated", "tx-1", 1, trigger_reason="MeterValuePeriodic",
        meter_value=1250))
    assert resp[0] == 3

    resp = csms.handle("STATION-A", ocpp201.heartbeat())
    assert resp[0] == 3 and TS_RE.match(resp[2]["currentTime"])

    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Ended", "tx-1", 2, trigger_reason="EVDeparted", meter_value=1500))
    assert resp[0] == 3 and resp[2]["idTokenInfo"]["status"] == "Accepted"
    assert "tx-1" in csms.ended and "tx-1" not in csms.transactions


# --- secure enforcement ---------------------------------------------------

def test_secure_boot_required():
    csms = MockCSMS201(secure=True)
    for frame in (ocpp201.authorize("TAG-A"), ocpp201.heartbeat(),
                  ocpp201.transaction_event("Started", "tx-1", 0,
                                            id_token="TAG-A")):
        resp = csms.handle("STATION-A", frame)
        assert resp[0] == 4 and resp[2] == "SecurityError", resp


def test_secure_authorize_allowlist_and_burned_token():
    csms = MockCSMS201(secure=True)
    csms.handle("STATION-A", ocpp201.boot_notification(serial_number="STATION-A"))
    resp = csms.handle("STATION-A", ocpp201.authorize("TAG-EVIL"))
    assert resp[2]["idTokenInfo"]["status"] == "Invalid"
    csms.handle("STATION-A", ocpp201.transaction_event(
        "Started", "tx-1", 0, id_token="TAG-A", meter_value=0))
    csms.handle("STATION-A", ocpp201.transaction_event(
        "Ended", "tx-1", 1, trigger_reason="EVDeparted", meter_value=10))
    resp = csms.handle("STATION-A", ocpp201.authorize("TAG-A"))
    assert resp[2]["idTokenInfo"]["status"] == "Invalid"  # burned after Ended


def test_secure_evse_binding_and_meter_decrease():
    csms = MockCSMS201(secure=True)
    csms.handle("STATION-A", ocpp201.boot_notification(serial_number="STATION-A"))
    csms.handle("STATION-A", ocpp201.transaction_event(
        "Started", "tx-1", 0, id_token="TAG-A", evse_id=1, connector_id=1,
        meter_value=1000))
    # same station, wrong EVSE
    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Ended", "tx-1", 1, trigger_reason="EVDeparted", evse_id=2,
        connector_id=1, meter_value=1100))
    assert resp[0] == 4 and resp[2] == "SecurityError"
    # meter going backwards
    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Updated", "tx-1", 1, trigger_reason="MeterValuePeriodic",
        meter_value=500))
    assert resp[0] == 4 and resp[2] == "PropertyConstraintViolation"
    # unknown transaction
    resp = csms.handle("STATION-A", ocpp201.transaction_event(
        "Ended", "tx-unknown", 1, trigger_reason="EVDeparted", meter_value=1))
    assert resp[0] == 4 and resp[2] == "NotFound"


def test_malformed_frames_never_raise():
    csms = MockCSMS201(secure=True)
    bad = ["garbage", [], [2], [2, "u", "Authorize", "not-a-dict"],
           [3, "u", {}], [2, "u", "NoSuchAction", {}],
           [2, "u", "TransactionEvent",
            {"eventType": "Started", "seqNo": True,
             "transactionInfo": {"transactionId": "tx-1"}}],
           [2, "u", "TransactionEvent",
            {"eventType": "Started", "seqNo": 0, "transactionInfo": "x",
             "evse": "y", "idToken": "z"}],
           [2, "u", "MeterValues", {"evseId": 1, "meterValue": "x"}]]
    csms.handle("STATION-A", ocpp201.boot_notification(serial_number="STATION-A"))
    for frame in bad:
        resp = csms.handle("STATION-A", frame)
        assert isinstance(resp, list) and resp[0] == 4, (frame, resp)


def test_custom_valid_tokens():
    csms = MockCSMS201(secure=True, valid_tokens={"ONLY-ME"})
    csms.handle("STATION-A", ocpp201.boot_notification(serial_number="STATION-A"))
    assert csms.handle("STATION-A", ocpp201.authorize("ONLY-ME"))[2][
        "idTokenInfo"]["status"] == "Accepted"
    assert csms.handle("STATION-A", ocpp201.authorize("TAG-A"))[2][
        "idTokenInfo"]["status"] == "Invalid"


# --- attacks --------------------------------------------------------------

def test_attacks_blocked_secure():
    rows = run_attacks(secure=True)
    assert [r["attack"] for r in rows] == list(ATTACKS)
    assert all(not r["succeeded"] for r in rows), rows


def test_attacks_succeed_vulnerable():
    rows = run_attacks(secure=False)
    assert [r["attack"] for r in rows] == list(ATTACKS)
    assert all(r["succeeded"] for r in rows), rows


@pytest.mark.parametrize("attack", ATTACKS)
def test_each_attack_secure_vs_vulnerable(attack):
    secure = {r["attack"]: r["succeeded"] for r in run_attacks(secure=True)}
    vuln = {r["attack"]: r["succeeded"] for r in run_attacks(secure=False)}
    assert secure[attack] is False
    assert vuln[attack] is True
