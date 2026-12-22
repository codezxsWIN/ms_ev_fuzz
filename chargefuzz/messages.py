import uuid
from datetime import datetime, timezone

def _get_unique_id():
    return str(uuid.uuid4()).replace('-', '')

def _get_timestamp():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def boot_notification(chargebox_id, vendor="ChargeFuzz", model="LabStation-1"):
    # OCPP 1.6 BootNotification.req requires chargePointVendor + chargePointModel.
    # chargeBoxId travels in the WebSocket URL in real deployments; kept here for lab tracing.
    return [2, _get_unique_id(), "BootNotification", {
        "chargeBoxId": chargebox_id,
        "chargePointVendor": vendor,
        "chargePointModel": model,
    }]

def authorize(id_tag):
    return [2, _get_unique_id(), "Authorize", {
        "idTag": id_tag
    }]

def start_transaction(connector_id, id_tag, meter_start):
    return [2, _get_unique_id(), "StartTransaction", {
        "idTag": id_tag,
        "meterStart": meter_start,
        "timestamp": _get_timestamp(),
        "connectorId": connector_id
    }]

def stop_transaction(transaction_id, meter_stop):
    return [2, _get_unique_id(), "StopTransaction", {
        "transactionId": int(transaction_id),
        "meterStop": meter_stop,
        "timestamp": _get_timestamp()
    }]

def meter_values(connector_id, transaction_id, value):
    return [2, _get_unique_id(), "MeterValues", {
        "connectorId": connector_id,
        "transactionId": int(transaction_id),
        "meterValue": [{
            "timestamp": _get_timestamp(),
            "sampledValue": [{
                "value": value
            }]
        }]
    }]

def heartbeat():
    return [2, _get_unique_id(), "Heartbeat", {}]

if __name__ == "__main__":
    print(boot_notification("CB001"))
    print(authorize("ID12345"))
    print(start_transaction(1, "ID12345", 0))
    print(stop_transaction(1001, 150))
    print(meter_values(1, 1001, 15.5))
    print(heartbeat())
