import copy
import random
import time
from typing import Any, Dict, List

_MUTATION_STRATEGIES = [
    "drop_field",
    "wrong_type",
    "negative_number",
    "huge_string",
    "swap_id",
    "replay_timestamp",
]

_ID_FIELDS = {"id", "user_id", "session_id", "request_id", "trace_id", "span_id"}
_TIMESTAMP_FIELDS = {"timestamp", "created_at", "updated_at", "ts", "time"}


def mutate_payload(payload: Dict[str, Any], rng: random.Random) -> Dict[str, Any]:
    """Return a deep copy of payload with exactly one mutation applied."""
    if not isinstance(payload, dict) or not payload:
        return copy.deepcopy(payload)

    mutated = copy.deepcopy(payload)
    strategy = rng.choice(_MUTATION_STRATEGIES)

    if strategy == "drop_field":
        key = rng.choice(list(mutated.keys()))
        del mutated[key]

    elif strategy == "wrong_type":
        key = rng.choice(list(mutated.keys()))
        val = mutated[key]
        if isinstance(val, bool):
            mutated[key] = rng.choice([0, 1, "true", "false", [], {}])
        elif isinstance(val, int):
            mutated[key] = rng.choice([str(val), float(val), [val], {str(val): val}])
        elif isinstance(val, float):
            mutated[key] = rng.choice([str(val), int(val), [val], {str(val): val}])
        elif isinstance(val, str):
            mutated[key] = rng.choice([len(val), [val], {val: val}, True])
        elif isinstance(val, list):
            mutated[key] = rng.choice([str(val), len(val), {str(i): v for i, v in enumerate(val)}])
        elif isinstance(val, dict):
            mutated[key] = rng.choice([str(val), len(val), list(val.items())])
        else:
            mutated[key] = None

    elif strategy == "negative_number":
        numeric_keys = [k for k, v in mutated.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if numeric_keys:
            key = rng.choice(numeric_keys)
            mutated[key] = -mutated[key]

    elif strategy == "huge_string":
        string_keys = [k for k, v in mutated.items() if isinstance(v, str)]
        if string_keys:
            key = rng.choice(string_keys)
            mutated[key] = "X" * 10000

    elif strategy == "swap_id":
        id_keys = [k for k in mutated.keys() if k in _ID_FIELDS]
        if id_keys:
            key = rng.choice(id_keys)
            mutated[key] = rng.choice(["swapped-id-123", 999999, "replay-attack", ""])

    elif strategy == "replay_timestamp":
        ts_keys = [k for k in mutated.keys() if k in _TIMESTAMP_FIELDS]
        if ts_keys:
            key = rng.choice(ts_keys)
            mutated[key] = int(time.time()) - rng.randint(86400, 31536000)

    return mutated


def mutate_sequence(seq: List[Dict[str, Any]], rng: random.Random) -> List[Dict[str, Any]]:
    """Return a new list with messages reordered and randomly duplicated."""
    if not seq:
        return []

    shuffled = seq[:]
    rng.shuffle(shuffled)

    result = []
    for msg in shuffled:
        result.append(msg)
        if rng.random() < 0.2:
            result.append(copy.deepcopy(msg))
    return result


if __name__ == "__main__":
    rng = random.Random(42)

    sample_payload = {
        "id": 42,
        "user_id": "user-123",
        "timestamp": 1690000000,
        "data": "hello",
        "count": 5,
        "flag": True,
    }

    mutated = mutate_payload(sample_payload, rng)
    assert mutated != sample_payload
    assert isinstance(mutated, dict)
    assert set(mutated.keys()).issubset(set(sample_payload.keys()) | {"id", "user_id", "timestamp"})

    seq = [{"seq": i} for i in range(5)]
    mutated_seq = mutate_sequence(seq, rng)
    assert len(mutated_seq) >= len(seq)
    assert all(isinstance(m, dict) for m in mutated_seq)
    assert mutated_seq != seq

    print("All asserts passed.")
