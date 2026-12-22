"""ChargeFuzz configuration: defaults < config file < environment < CLI flags.

Config file is TOML (stdlib ``tomllib``, Python 3.11+) or JSON, chosen by
file extension (``.toml`` / ``.json``; unknown extensions are tried as TOML
then JSON). Keys may be flat or nested under a ``[chargefuzz]`` table /
``"chargefuzz"`` object::

    # chargefuzz.toml
    timeout = 5.0      # seconds per connect / OCPP call
    retries = 2        # connect retries after the first attempt
    log_level = "INFO" # DEBUG | INFO | WARNING | ERROR | CRITICAL

Environment overrides: ``CHARGEFUZZ_TIMEOUT``, ``CHARGEFUZZ_RETRIES``,
``CHARGEFUZZ_LOG_LEVEL``, and ``CHARGEFUZZ_CONFIG`` (path to the config
file, used when no explicit path is given). CLI flags override everything
(applied by the CLI, not here).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised only on <3.11
    tomllib = None

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

_ENV_KEYS = {
    "timeout": "CHARGEFUZZ_TIMEOUT",
    "retries": "CHARGEFUZZ_RETRIES",
    "log_level": "CHARGEFUZZ_LOG_LEVEL",
}


@dataclass
class Config:
    timeout: float = 5.0
    retries: int = 2
    log_level: str = "INFO"
    # Where the file layer came from (None = defaults/env only); diagnostic.
    config_path: str | None = field(default=None, compare=False)

    def __post_init__(self):
        self.timeout = _coerce_timeout(self.timeout, "timeout")
        self.retries = _coerce_retries(self.retries, "retries")
        self.log_level = _coerce_log_level(self.log_level, "log_level")


def _coerce_timeout(value, source):
    try:
        timeout = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{source}: timeout must be a number, got {value!r}") from None
    if timeout <= 0:
        raise ValueError(f"{source}: timeout must be > 0, got {timeout}")
    return timeout


def _coerce_retries(value, source):
    # bool is an int subclass; reject it explicitly.
    if isinstance(value, bool):
        raise ValueError(f"{source}: retries must be an integer, got {value!r}")
    try:
        retries = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{source}: retries must be an integer, got {value!r}") from None
    if isinstance(value, float) and value != retries:
        raise ValueError(f"{source}: retries must be an integer, got {value!r}")
    if retries < 0:
        raise ValueError(f"{source}: retries must be >= 0, got {retries}")
    return retries


def _coerce_log_level(value, source):
    level = str(value).strip().upper()
    if level not in LOG_LEVELS:
        raise ValueError(
            f"{source}: log_level must be one of {', '.join(LOG_LEVELS)}, got {value!r}")
    return level


_COERCERS = {
    "timeout": _coerce_timeout,
    "retries": _coerce_retries,
    "log_level": _coerce_log_level,
}


def _read_config_file(path):
    """Return the raw key/value dict from a TOML or JSON config file."""
    with open(path, "rb") as fh:
        raw = fh.read()
    suffix = os.path.splitext(str(path))[1].lower()
    data = None
    errors = []
    loaders = []
    if suffix == ".json":
        loaders = ["json"]
    elif suffix == ".toml":
        loaders = ["toml"]
    else:
        loaders = ["toml", "json"]
    for kind in loaders:
        try:
            if kind == "toml":
                if tomllib is None:
                    raise ValueError(
                        "TOML config needs Python 3.11+ (tomllib); use a .json config")
                data = tomllib.loads(raw.decode("utf-8"))
            else:
                data = json.loads(raw.decode("utf-8"))
            break
        except ValueError as exc:  # JSONDecodeError / TOMLDecodeError / UnicodeDecodeError
            errors.append(f"{kind}: {exc}")
    if data is None:
        raise ValueError(f"could not parse config file {path}: {'; '.join(errors)}")
    if not isinstance(data, dict):
        raise ValueError(f"config file {path}: top level must be a table/object")
    nested = data.get("chargefuzz")
    if isinstance(nested, dict):
        merged = {k: v for k, v in data.items() if k != "chargefuzz"}
        merged.update(nested)
        data = merged
    return data


def load_config(path=None, env=None):
    """Load configuration with precedence env > file > defaults.

    ``path`` is an explicit config file; when omitted, ``CHARGEFUZZ_CONFIG``
    from the environment is used if set. An explicitly named file that does
    not exist (or does not parse) raises ``ValueError``/``OSError`` — a typo
    must never silently fall back to defaults. Unknown keys are ignored.
    ``env`` defaults to ``os.environ`` (injectable for tests).
    """
    env = os.environ if env is None else env
    values = {}
    config_path = path if path is not None else env.get("CHARGEFUZZ_CONFIG") or None
    if config_path:
        file_values = _read_config_file(config_path)
        for key, coerce in _COERCERS.items():
            if key in file_values:
                values[key] = coerce(file_values[key], f"{config_path}: {key}")
    for key, env_name in _ENV_KEYS.items():
        raw = env.get(env_name)
        if raw is not None and str(raw).strip() != "":
            values[key] = _COERCERS[key](str(raw).strip(), env_name)
    return Config(config_path=str(config_path) if config_path else None, **values)
