"""OCPP 2.0.1 message builders + mock CSMS (local lab only).

Builders return CALL frames [2, uid, action, payload], matching
chargefuzz.messages (OCPP 1.6). MockCSMS201 secure mode enforces boot,
idToken allowlist, transaction ownership (station+EVSE), monotonic seqNo
and sane meter values; vulnerable mode is lax on all of those.
"""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Union

VALID_TOKENS: Set[str] = {"TAG-A", "TAG-B", "TAG-123"}
VALID_STATUSES = {"Available", "Occupied", "Reserved", "Unavailable", "Faulted"}
VALID_EVENT_TYPES = {"Started", "Updated", "Ended"}

__all__ = [
    "boot_notification", "authorize", "transaction_event",
    "status_notification", "heartbeat", "meter_values",
    "MockCSMS201", "VALID_TOKENS",
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uid() -> str:
    return uuid.uuid4().hex


def _error(uid: str, code: str, desc: str) -> List[Any]:
    return [4, uid, code, desc, {}]


def _result(uid: str, payload: Dict[str, Any]) -> List[Any]:
    return [3, uid, payload]


def boot_notification(
    model: str = "LabStation-1",
    vendor_name: str = "ChargeFuzz",
    reason: str = "PowerUp",
    serial_number: Optional[str] = None,
) -> List[Any]:
    cs = {"model": model, "vendorName": vendor_name}
    if serial_number:
        cs["serialNumber"] = serial_number
    return [2, _uid(), "BootNotification", {"chargingStation": cs, "reason": reason}]


def authorize(id_token: str, token_type: str = "Central") -> List[Any]:
    return [2, _uid(), "Authorize", {"idToken": {"idToken": id_token, "type": token_type}}]


def transaction_event(
    event_type: str,
    transaction_id: Union[str, int],
    seq_no: int,
    trigger_reason: str = "Authorized",
    id_token: Optional[str] = None,
    token_type: str = "Central",
    evse_id: int = 1,
    connector_id: int = 1,
    meter_value: Optional[Union[float, List[Dict[str, Any]]]] = None,
    timestamp: Optional[str] = None,
) -> List[Any]:
    ts = timestamp or _now()
    payload: Dict[str, Any] = {
        "eventType": event_type,
        "timestamp": ts,
        "triggerReason": trigger_reason,
        "seqNo": seq_no,
        "transactionInfo": {"transactionId": str(transaction_id)},
    }
    if id_token is not None:
        payload["idToken"] = {"idToken": id_token, "type": token_type}
    if evse_id is not None:
        payload["evse"] = {"id": evse_id, "connectorId": connector_id}
    if meter_value is not None:
        if isinstance(meter_value, (int, float)):
            payload["meterValue"] = [{
                "timestamp": ts,
                "sampledValue": [{
                    "value": float(meter_value),
                    "measurand": "Energy.Active.Import.Register",
                    "unitOfMeasure": {"unit": "Wh"}
                }]
            }]
        else:
            payload["meterValue"] = meter_value
    return [2, _uid(), "TransactionEvent", payload]


def status_notification(
    evse_id: int = 1,
    connector_id: int = 1,
    connector_status: str = "Available",
    timestamp: Optional[str] = None,
) -> List[Any]:
    return [2, _uid(), "StatusNotification", {
        "evseId": evse_id,
        "connectorId": connector_id,
        "connectorStatus": connector_status,
        "timestamp": timestamp or _now(),
    }]


def heartbeat() -> List[Any]:
    return [2, _uid(), "Heartbeat", {}]


def meter_values(
    evse_id: int = 1,
    value: float = 0.0,
    transaction_id: Optional[Union[str, int]] = None,
    timestamp: Optional[str] = None,
) -> List[Any]:
    ts = timestamp or _now()
    payload: Dict[str, Any] = {
        "evseId": evse_id,
        "meterValue": [{
            "timestamp": ts,
            "sampledValue": [{
                "value": float(value),
                "measurand": "Energy.Active.Import.Register",
                "unitOfMeasure": {"unit": "Wh"}
            }]
        }]
    }
    if transaction_id is not None:
        payload["transactionId"] = str(transaction_id)
    return [2, _uid(), "MeterValues", payload]


class MockCSMS201:
    VALID_TOKENS = VALID_TOKENS

    def __init__(self, secure: bool = True, valid_tokens: Optional[Set[str]] = None) -> None:
        self.secure = secure
        self.valid_tokens: Set[str] = set(VALID_TOKENS if valid_tokens is None else valid_tokens)
        self.booted: Set[str] = set()
        self.connected: Set[str] = set()
        self.transactions: Dict[str, Dict[str, Any]] = {}
        self.ended: Dict[str, Dict[str, Any]] = {}
        self.burned_tokens: Set[str] = set()

    def connect(self, station_id: str) -> bool:
        if self.secure and station_id in self.connected:
            return False
        self.connected.add(station_id)
        return True

    def disconnect(self, station_id: str) -> None:
        self.connected.discard(station_id)

    def handle(self, station_id: str, frame: List[Any]) -> List[Any]:
        if not isinstance(frame, list) or len(frame) < 3:
            uid = frame[1] if isinstance(frame, list) and len(frame) > 1 else "unknown"
            return _error(uid, "FormationViolation", "Malformed frame")
        msg_type, uid, action = frame[0], frame[1], frame[2]
        payload = frame[3] if len(frame) > 3 else {}
        if msg_type != 2:
            return _error(uid, "NotSupported", f"Message type {msg_type} not supported")
        if not isinstance(payload, dict):
            return _error(uid, "FormationViolation", "Payload must be an object")

        if action == "BootNotification":
            return self._handle_boot(station_id, uid, payload)
        if not self.secure and station_id not in self.booted:
            pass
        elif self.secure and station_id not in self.booted:
            return _error(uid, "SecurityError", "Boot required")

        handlers = {
            "Authorize": self._handle_authorize,
            "Heartbeat": self._handle_heartbeat,
            "StatusNotification": self._handle_status,
            "MeterValues": self._handle_meter_values,
            "TransactionEvent": self._handle_transaction_event,
        }
        handler = handlers.get(action)
        if not handler:
            return _error(uid, "NotImplemented", f"Action {action} not implemented")
        return handler(station_id, uid, payload)

    def _handle_boot(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        if self.secure:
            cs = payload.get("chargingStation")
            if not isinstance(cs, dict) or not cs.get("model") or not cs.get("vendorName"):
                return _error(uid, "FormationViolation", "Invalid chargingStation")
            sn = cs.get("serialNumber")
            if sn and sn != station_id:
                return _error(uid, "SecurityError", "Station ID mismatch")
            if "stationId" in payload and payload["stationId"] != station_id:
                return _error(uid, "SecurityError", "Station ID mismatch")
        self.booted.add(station_id)
        return _result(uid, {"currentTime": _now(), "interval": 300, "status": "Accepted"})

    def _handle_authorize(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        id_token = payload.get("idToken", {}).get("idToken", "")
        if self.secure:
            status = "Accepted" if id_token in self.valid_tokens and id_token not in self.burned_tokens else "Invalid"
        else:
            status = "Accepted"
        return _result(uid, {"idTokenInfo": {"status": status}})

    def _handle_heartbeat(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        return _result(uid, {"currentTime": _now()})

    def _handle_status(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        if self.secure:
            status = payload.get("connectorStatus")
            evse_id = payload.get("evseId")
            conn_id = payload.get("connectorId")
            if status not in VALID_STATUSES:
                return _error(uid, "FormationViolation", "Invalid connectorStatus")
            if not isinstance(evse_id, int) or isinstance(evse_id, bool) or evse_id < 0:
                return _error(uid, "FormationViolation", "Invalid evseId")
            if not isinstance(conn_id, int) or isinstance(conn_id, bool) or conn_id < 0:
                return _error(uid, "FormationViolation", "Invalid connectorId")
        return _result(uid, {})

    def _meter_values(self, payload: Dict[str, Any]) -> Optional[List[float]]:
        raw = payload.get("meterValue")
        if raw is None:
            return None
        if not isinstance(raw, list):
            return []
        vals = []
        for mv in raw:
            if not isinstance(mv, dict) or not isinstance(mv.get("sampledValue"), list):
                return []
            for sv in mv["sampledValue"]:
                if not isinstance(sv, dict):
                    return []
                v = sv.get("value")
                if not isinstance(v, (int, float)) or isinstance(v, bool):
                    return []
                vals.append(float(v))
        return vals

    def _handle_meter_values(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        if self.secure:
            mv = self._meter_values(payload)
            if not mv or any(v < 0 or v > 1e9 for v in mv):
                return _error(uid, "PropertyConstraintViolation", "Invalid meter values")
            tx_id = payload.get("transactionId")
            if tx_id:
                tx = self.transactions.get(tx_id)
                if not tx or tx.get("owner") != station_id:
                    return _error(uid, "SecurityError", "Transaction not found or not owned")
        return _result(uid, {})

    def _handle_transaction_event(self, station_id: str, uid: str, payload: Dict[str, Any]) -> List[Any]:
        event_type = payload.get("eventType")
        tx_info = payload.get("transactionInfo")
        tx_id = tx_info.get("transactionId") if isinstance(tx_info, dict) else None
        seq_no = payload.get("seqNo")
        _tok = payload.get("idToken")
        id_token = _tok.get("idToken") if isinstance(_tok, dict) else None
        evse = payload.get("evse")
        evse = evse if isinstance(evse, dict) else {}
        evse_id = evse.get("id")
        conn_id = evse.get("connectorId")

        if event_type not in VALID_EVENT_TYPES:
            return _error(uid, "FormationViolation", "Invalid eventType")
        if not isinstance(seq_no, int) or isinstance(seq_no, bool) or seq_no < 0:
            return _error(uid, "FormationViolation", "Invalid seqNo")
        if not tx_id or not isinstance(tx_id, str):
            return _error(uid, "FormationViolation", "Missing transactionId")

        if event_type == "Started":
            return self._handle_started(station_id, uid, payload, tx_id, seq_no, id_token, evse_id, conn_id)
        return self._handle_updated_ended(station_id, uid, payload, tx_id, seq_no, event_type, evse_id, conn_id)

    def _handle_started(
        self, station_id: str, uid: str, payload: Dict[str, Any], tx_id: str,
        seq_no: int, id_token: Optional[str], evse_id: Optional[int], conn_id: Optional[int]
    ) -> List[Any]:
        if self.secure:
            if not id_token or id_token not in self.valid_tokens or id_token in self.burned_tokens:
                return _error(uid, "SecurityError", "Unauthorized or burned token")
            if tx_id in self.transactions or tx_id in self.ended:
                return _error(uid, "SecurityError", "Transaction ID replay")
            if evse_id is None:
                return _error(uid, "FormationViolation", "Missing evse")
            for t in self.transactions.values():
                if t["owner"] == station_id and t["evse_id"] == evse_id and t["connector_id"] == conn_id:
                    return _error(uid, "OccurrenceConstraintViolation", "EVSE already has active transaction")
            mv = self._meter_values(payload)
            if mv is not None and (not mv or any(v < 0 or v > 1e9 for v in mv)):
                return _error(uid, "PropertyConstraintViolation", "Invalid meter value")
            self.transactions[tx_id] = {
                "owner": station_id, "evse_id": evse_id, "connector_id": conn_id,
                "id_token": id_token, "last_seq": seq_no, "meter": mv[0] if mv else 0.0
            }
        else:
            self.transactions[tx_id] = {
                "owner": station_id, "evse_id": evse_id, "connector_id": conn_id,
                "id_token": id_token, "last_seq": seq_no, "meter": 0.0
            }
        resp = {"idTokenInfo": {"status": "Accepted"}} if id_token else {}
        return _result(uid, resp)

    def _handle_updated_ended(
        self, station_id: str, uid: str, payload: Dict[str, Any], tx_id: str,
        seq_no: int, event_type: str, evse_id: Optional[int], conn_id: Optional[int]
    ) -> List[Any]:
        tx = self.transactions.get(tx_id)
        if self.secure:
            if not tx:
                return _error(uid, "NotFound", "Transaction not found")
            if tx["owner"] != station_id:
                return _error(uid, "SecurityError", "Transaction owned by other station")
            if evse_id is not None and (tx["evse_id"] != evse_id or tx["connector_id"] != conn_id):
                return _error(uid, "SecurityError", "EVSE mismatch")
            if seq_no <= tx["last_seq"]:
                return _error(uid, "SecurityError", "Sequence number not increasing")
            mv = self._meter_values(payload)
            if mv is not None:
                if not mv or any(v < 0 or v > 1e9 for v in mv):
                    return _error(uid, "PropertyConstraintViolation", "Invalid meter value")
                if mv[0] < tx["meter"]:
                    return _error(uid, "PropertyConstraintViolation", "Meter value decreased")
                tx["meter"] = mv[0]
            tx["last_seq"] = seq_no
        else:
            if not tx:
                tx = self.transactions[tx_id] = {
                    "owner": station_id, "evse_id": evse_id, "connector_id": conn_id,
                    "id_token": None, "last_seq": seq_no, "meter": 0.0
                }
            tx["last_seq"] = seq_no

        if event_type == "Ended":
            self.ended[tx_id] = self.transactions.pop(tx_id)
            if self.secure and tx.get("id_token"):
                self.burned_tokens.add(tx["id_token"])
            return _result(uid, {"idTokenInfo": {"status": "Accepted"}} if tx.get("id_token") else {})
        return _result(uid, {})

