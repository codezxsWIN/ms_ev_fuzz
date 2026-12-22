# oracle.py
"""Module containing InvariantOracle class."""

class InvariantOracle:
    def check_auth_binding(self, owner_station, acting_station, action):
        violations = []
        if owner_station != acting_station:
            violations.append(
                f"AUTH_BINDING_VIOLATION: Action '{action}' attempted by station '{acting_station}' "
                f"but resource is bound to station '{owner_station}'."
            )
        return violations

    def check_meter_monotonic(self, prev, current):
        violations = []
        try:
            if current < prev:
                violations.append(
                    f"METER_MONOTONIC_VIOLATION: Meter value decreased from '{prev}' to '{current}'."
                )
        except TypeError:
            violations.append("METER_MONOTONIC_VIOLATION: Invalid meter values for comparison.")
        return violations

    def check_session_displacement(self, existing, new_conn_station, same_id):
        violations = []
        if same_id and existing is not None:
            if existing != new_conn_station:
                violations.append(
                    f"SESSION_DISPLACEMENT_VIOLATION: Session ID collided. "
                    f"Existing connection from '{existing}' is being displaced by '{new_conn_station}'."
                )
        return violations

    def check_schema(self, payload, required_fields):
        violations = []
        if not isinstance(payload, dict):
            violations.append("SCHEMA_VIOLATION: Payload is not a dictionary.")
            return violations

        for field in required_fields:
            if field not in payload:
                violations.append(f"SCHEMA_VIOLATION: Missing required field '{field}'.")
        return violations


if __name__ == "__main__":
    oracle = InvariantOracle()

    # check_auth_binding tests
    assert oracle.check_auth_binding("station_A", "station_A", "read") == []
    assert len(oracle.check_auth_binding("station_A", "station_B", "write")) == 1
    assert "AUTH_BINDING_VIOLATION" in oracle.check_auth_binding("station_A", "station_B", "write")[0]

    # check_meter_monotonic tests
    assert oracle.check_meter_monotonic(10, 15) == []
    assert oracle.check_meter_monotonic(10, 10) == []
    assert len(oracle.check_meter_monotonic(15, 10)) == 1
    assert "METER_MONOTONIC_VIOLATION" in oracle.check_meter_monotonic(15, 10)[0]

    # check_session_displacement tests
    # If same_id is False, no violation even if stations differ (new session)
    assert oracle.check_session_displacement(None, "station_A", False) == []
    assert oracle.check_session_displacement("station_A", "station_A", True) == []
    assert len(oracle.check_session_displacement("station_A", "station_B", True)) == 1
    assert "SESSION_DISPLACEMENT_VIOLATION" in oracle.check_session_displacement("station_A", "station_B", True)[0]

    # check_schema tests
    assert oracle.check_schema({"a": 1, "b": 2}, ["a", "b"]) == []
    assert len(oracle.check_schema({"a": 1}, ["a", "b"])) == 1
    assert "SCHEMA_VIOLATION" in oracle.check_schema({"a": 1}, ["a", "b"])[0]
    assert len(oracle.check_schema([], ["a"])) == 1  # Not a dict
    assert len(oracle.check_schema({"a": 1, "b": 2}, ["a", "b", "c"])) == 1

    print("All assertions passed.")
