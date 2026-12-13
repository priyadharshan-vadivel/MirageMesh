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
