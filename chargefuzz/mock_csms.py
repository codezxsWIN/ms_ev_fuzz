import json
import uuid
from typing import Dict, Any, List, Union

class SecurityError(Exception):
    pass

class MockCSMS:
    VALID_TAGS = {"TAG-A", "TAG-B", "TAG-123"}

    def __init__(self, secure: bool = True):
        self.secure = secure
        self.transactions: Dict[int, Dict[str, Any]] = {}
        self.stopped: Dict[int, Dict[str, Any]] = {}
        self.connected: set = set()
        self.booted: set = set()
        self.counter = 1000

    def connect(self, station_id: str) -> bool:
        # Session displacement: secure refuses a second live connection
        # claiming an already-connected station identity.
        if self.secure and station_id in self.connected:
            return False
        self.connected.add(station_id)
        return True

    def disconnect(self, station_id: str) -> None:
        self.connected.discard(station_id)

    def handle(self, station_id: str, message: List) -> List:
        if not isinstance(message, list) or len(message) < 3:
            return [4, message[1] if len(message) > 1 else "unknown", "FormationViolation", "Invalid message format", {}]

        msg_type, uid, action = message[0], message[1], message[2]
        payload = message[3] if len(message) > 3 else {}
        if not isinstance(payload, dict):
            return [4, uid, "FormationViolation", "Payload must be an object", {}]

        if msg_type != 2:
            return [4, uid, "NotSupported", f"Message type {msg_type} not supported", {}]

        if action == "BootNotification":
            return self._handle_boot(station_id, uid, payload)
        elif action == "Authorize":
            return self._handle_authorize(uid, payload)
        elif action == "Heartbeat":
            return self._handle_heartbeat(uid)
        elif action == "StartTransaction":
            return self._handle_start_transaction(station_id, uid, payload)
        elif action == "MeterValues":
            return [3, uid, {}]
        elif action == "StopTransaction":
            return self._handle_stop_transaction(station_id, uid, payload)
        else:
            return [4, uid, "NotImplemented", f"Action {action} not implemented", {}]

    def _handle_boot(self, station_id: str, uid: str, payload: Dict) -> List:
        claimed = payload.get("chargeBoxId")
        if self.secure and claimed and claimed != station_id:
            return [4, uid, "SecurityError", "chargeBoxId does not match connection identity", {}]
        self.booted.add(station_id)
        response = {
            "status": "Accepted",
            "currentTime": "2024-01-01T00:00:00Z",
            "interval": 300
        }
        return [3, uid, response]

    def _handle_authorize(self, uid: str, payload: Dict) -> List:
        tag = payload.get("idTag")
        status = "Accepted" if (not self.secure or tag in self.VALID_TAGS) else "Invalid"
        return [3, uid, {"idTagInfo": {"status": status}}]

    def _handle_heartbeat(self, uid: str) -> List:
        response = {"currentTime": "2024-01-01T00:00:00Z"}
        return [3, uid, response]

    def _handle_start_transaction(self, station_id: str, uid: str, payload: Dict) -> List:
        if self.secure:
            if not all(k in payload for k in ("connectorId", "idTag", "meterStart", "timestamp")):
                return [4, uid, "FormationViolation", "StartTransaction missing required fields", {}]
            if payload.get("idTag") not in self.VALID_TAGS:
                return [3, uid, {"transactionId": 0, "idTagInfo": {"status": "Invalid"}}]
            meter_start = payload.get("meterStart")
            if not isinstance(meter_start, (int, float)) or isinstance(meter_start, bool) or meter_start < 0:
                return [4, uid, "FormationViolation", "meterStart must be a non-negative number", {}]
            for tx in self.transactions.values():
                if tx["owner"] == station_id and tx["connector_id"] == payload.get("connectorId"):
                    return [4, uid, "OccurrenceConstraintViolation", "connector already has an active transaction", {}]
        self.counter += 1
        transaction_id = self.counter
        self.transactions[transaction_id] = {
            "owner": station_id,
            "connector_id": payload.get("connectorId"),
            "id_tag": payload.get("idTag"),
            "meter_start": payload.get("meterStart"),
            "timestamp": payload.get("timestamp")
        }
        response = {
            "transactionId": transaction_id,
            "idTagInfo": {"status": "Accepted"}
        }
        return [3, uid, response]

    def _handle_stop_transaction(self, station_id: str, uid: str, payload: Dict) -> List:
        transaction_id = payload.get("transactionId")
        if not isinstance(transaction_id, int) or isinstance(transaction_id, bool):
            return [4, uid, "FormationViolation", "transactionId must be an integer", {}]
        if transaction_id not in self.transactions:
            if not self.secure:
                # Lax CSMS: accepts stops for unknown / already-stopped tx
                # (out-of-order and replay attacks succeed).
                return [3, uid, {"idTagInfo": {"status": "Accepted"}}]
            return [4, uid, "NotFound", f"Transaction {transaction_id} not found", {}]

        tx = self.transactions[transaction_id]
        if self.secure and tx["owner"] != station_id:
            return [4, uid, "SecurityError", f"Station {station_id} not owner of transaction {transaction_id}", {}]

        if self.secure:
            meter_stop = payload.get("meterStop")
            if not isinstance(meter_stop, (int, float)) or isinstance(meter_stop, bool):
                return [4, uid, "FormationViolation", "meterStop must be a number", {}]
            if meter_stop < (tx.get("meter_start") or 0) or meter_stop > 10**9:
                return [4, uid, "PropertyConstraintViolation", "meterStop out of plausible range", {}]
        self.stopped[transaction_id] = self.transactions.pop(transaction_id)
        response = {"idTagInfo": {"status": "Accepted"}}
        return [3, uid, response]

if __name__ == "__main__":
    print("Testing secure mode...")
    csms_secure = MockCSMS(secure=True)

    # BootNotification
    resp = csms_secure.handle("station1", [2, "uid1", "BootNotification", {"chargePointVendor": "Test", "chargePointModel": "Model1"}])
    assert resp[0] == 3 and resp[2]["status"] == "Accepted", "BootNotification failed"

    # Authorize
    resp = csms_secure.handle("station1", [2, "uid2", "Authorize", {"idTag": "TAG-A"}])
    assert resp[0] == 3 and resp[2]["idTagInfo"]["status"] == "Accepted", "Authorize failed"

    # Heartbeat
    resp = csms_secure.handle("station1", [2, "uid3", "Heartbeat", {}])
    assert resp[0] == 3 and "currentTime" in resp[2], "Heartbeat failed"

    # StartTransaction by station1
    resp = csms_secure.handle("station1", [2, "uid4", "StartTransaction", {"connectorId": 1, "idTag": "TAG-A", "meterStart": 0, "timestamp": "2024-01-01T00:00:00Z"}])
    assert resp[0] == 3 and "transactionId" in resp[2], "StartTransaction failed"
    tx_id = resp[2]["transactionId"]
    assert tx_id == 1001, f"Expected transactionId 1001, got {tx_id}"

    # StopTransaction by owner (station1) - should succeed
    resp = csms_secure.handle("station1", [2, "uid5", "StopTransaction", {"transactionId": tx_id, "meterStop": 100, "timestamp": "2024-01-01T01:00:00Z"}])
    assert resp[0] == 3 and resp[2]["idTagInfo"]["status"] == "Accepted", "StopTransaction by owner failed"

    # Start another transaction
    resp = csms_secure.handle("station1", [2, "uid6", "StartTransaction", {"connectorId": 1, "idTag": "TAG-B", "meterStart": 0, "timestamp": "2024-01-01T02:00:00Z"}])
    assert resp[0] == 3, "Second StartTransaction failed"
    tx_id2 = resp[2]["transactionId"]

    # StopTransaction by non-owner (station2) - should raise SecurityError
    resp = csms_secure.handle("station2", [2, "uid7", "StopTransaction", {"transactionId": tx_id2, "meterStop": 50, "timestamp": "2024-01-01T03:00:00Z"}])
    assert resp[0] == 4 and resp[2] == "SecurityError", "non-owner stop not blocked"

    print("Secure mode tests passed!")

    print("Testing vulnerable mode...")
    csms_vuln = MockCSMS(secure=False)

    # StartTransaction by station1
    resp = csms_vuln.handle("station1", [2, "uid8", "StartTransaction", {"connectorId": 1, "idTag": "TAG-A", "meterStart": 0, "timestamp": "2024-01-01T00:00:00Z"}])
    assert resp[0] == 3, "Vulnerable StartTransaction failed"
    tx_id3 = resp[2]["transactionId"]

    # StopTransaction by non-owner (station2) - should succeed in vulnerable mode
    resp = csms_vuln.handle("station2", [2, "uid9", "StopTransaction", {"transactionId": tx_id3, "meterStop": 75, "timestamp": "2024-01-01T01:00:00Z"}])
    assert resp[0] == 3 and resp[2]["idTagInfo"]["status"] == "Accepted", "Vulnerable StopTransaction by non-owner failed"

    print("Vulnerable mode tests passed!")
    print("All tests passed!")
