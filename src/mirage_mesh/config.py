"""Settings loader (FR-S3). Validates on load; stdlib only (tomllib)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BACKENDS = ("console", "file")


@dataclass(frozen=True)
class Settings:
    log_dir: Path
    orchestration_log: Path
    notify_backends: tuple[str, ...]
    notify_file: Path
    account: str
    watch_key: str
    honeytoken_path: str
    tau_seconds: float
    weights: tuple[float, ...]
    seed: int
    # Lab/deployment wiring (EXTENSION: not part of the paper's method). Defaults keep old configs valid.
    network_decoy_id: str = "network-ssh-cowrie-01"
    system_decoy_id: str = "system-account-01"
    software_decoy_id: str = "software-fakeadmin-01"
    data_decoy_id: str = "data-honeytoken-01"
    cowrie_log: str = "/opt/cowrie-run/var/log/cowrie/cowrie.json"
    auth_log: str = "/var/log/auth.log"
    audit_log: str = "/var/log/audit/audit.log"
    software_bind: str = "127.0.0.1:8080"
    state_dir: Path = Path("/var/lib/mirage-mesh")


def load_settings(path: str | Path) -> Settings:
    try:
        d: dict[str, Any] = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        log_dir = Path(d["paths"]["log_dir"])
        backends = tuple(d["notify"]["backends"])
        weights = tuple(float(w) for w in d["evaluation"]["weights"])
        s = Settings(
            log_dir=log_dir,
            orchestration_log=Path(d["paths"]["orchestration_log"]),
            notify_backends=backends,
            notify_file=Path(d["notify"].get("file", log_dir / "notifications.log")),
            account=str(d["system"]["account"]),
            watch_key=str(d["data"]["watch_key"]),
            honeytoken_path=str(d["data"]["honeytoken_path"]),
            tau_seconds=float(d["evaluation"]["tau_seconds"]),
            weights=weights,
            seed=int(d["evaluation"]["seed"]),
            network_decoy_id=str(d.get("network", {}).get("decoy_id", Settings.network_decoy_id)),
            system_decoy_id=str(d.get("system", {}).get("decoy_id", Settings.system_decoy_id)),
            software_decoy_id=str(d.get("software", {}).get("decoy_id", Settings.software_decoy_id)),
            data_decoy_id=str(d.get("data", {}).get("decoy_id", Settings.data_decoy_id)),
            cowrie_log=str(d.get("network", {}).get("cowrie_log", Settings.cowrie_log)),
            auth_log=str(d.get("system", {}).get("auth_log", Settings.auth_log)),
            audit_log=str(d.get("data", {}).get("audit_log", Settings.audit_log)),
            software_bind=str(d.get("software", {}).get("bind", Settings.software_bind)),
            state_dir=Path(d.get("paths", {}).get("state_dir", Settings.state_dir)),
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid configuration {path}: {exc!r}") from exc
    if not set(s.notify_backends) <= set(BACKENDS):
        raise ValueError(f"unknown notifier backend in {s.notify_backends}")
    if len(s.weights) != 5 or min(s.weights) < 0 or abs(sum(s.weights) - 1) > 1e-9:
        raise ValueError("evaluation.weights must be 5 non-negative numbers summing to 1")
    if s.tau_seconds <= 0:
        raise ValueError("tau_seconds must be positive")
    return s
