"""Configuration: config/mirage.yaml merged over built-in defaults."""
from __future__ import annotations

import copy
import os
import socket
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULTS = {
    "host": None,                     # None -> this machine's host name
    "backend": "sim",
    "home": "var",                    # state, logs and sim sandbox live here
    "rotation": {
        "interval_seconds": 86400,    # 24 h timer (section 7)
        "jitter_fraction": 0.05,      # small random delay added to each timer period [ASSUMPTION]
        "retire_grace_seconds": 300,  # old decoy stays monitored this long [ASSUMPTION]
        "lock_timeout_seconds": 30,
    },
    "web": {
        "bind": "127.0.0.1",
        "port": 8080,
        "verify_url": "http://127.0.0.1:8080",   # None -> verify in-process only
        "verify_timeout_seconds": 3.0,
        "rate_limit_per_minute": 30,             # scanner limit per IP [ASSUMPTION]
        "brute_force_failures": 5,               # section 6.2
        "brute_force_window_seconds": 60,
        "scan_404_threshold": 20,                # unknown paths per minute = scanning [ASSUMPTION]
    },
    "triggers": {
        "cooldown_seconds": 300,      # per layer; repeated Critical alerts merge [ASSUMPTION]
        "poll_seconds": 0.5,          # how often `watch` reads the logs
    },
    "network": {
        "cowrie_image": "cowrie/cowrie",         # pin a tested tag before M6
        "public_port": 22,
    },
}


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


@dataclass
class Config:
    data: dict
    source: str | None = None

    def __getitem__(self, key):
        return self.data[key]

    @property
    def home(self) -> Path:
        return Path(self.data["home"]).expanduser().resolve()

    @property
    def host(self) -> str:
        return self.data["host"] or socket.gethostname()

    @property
    def backend(self) -> str:
        return self.data["backend"]


def load_config(path=None, overrides=None) -> Config:
    """Load YAML config. Order: defaults < file < MIRAGE_HOME env < overrides."""
    data = DEFAULTS
    if path:
        with open(path) as fh:
            loaded = yaml.safe_load(fh) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{path}: top level must be a mapping")
        data = _merge(data, loaded)
    if os.environ.get("MIRAGE_HOME"):
        data = _merge(data, {"home": os.environ["MIRAGE_HOME"]})
    data = _merge(data, overrides or {})
    if data["backend"] not in ("sim", "linux"):
        raise ValueError("backend must be 'sim' or 'linux'")
    return Config(data, str(path) if path else None)
