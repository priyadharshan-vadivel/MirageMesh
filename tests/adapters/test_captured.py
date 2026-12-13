"""Adapter tests over REAL captured lab logs (corpora/samples/<source>/captured/). They skip until captures exist."""

import json
from pathlib import Path

import pytest

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.data_auditd import AuditGrouper, DataAuditdAdapter
from mirage_mesh.adapters.network_cowrie import CowrieAdapter
from mirage_mesh.adapters.system_authlog import AuthLogAdapter
from mirage_mesh.kb.loader import validate_against_kb

SAMPLES = Path(__file__).parents[2] / "corpora" / "samples"


def captured(source: str) -> list[Path]:
    return sorted(p for p in (SAMPLES / source / "captured").glob("*") if p.is_file() and p.name != "README.txt")


@pytest.mark.parametrize("path", captured("authlog"), ids=lambda p: p.name)
def test_captured_authlog(path: Path) -> None:
    ad = AuthLogAdapter()
    n = 0
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ev = normalize(ad, ln)
        if ev is None:
            continue
        n += 1
        validate_against_kb(ev)
        assert ev.username == "backup-admin" and ev.decoy_layer == "system", ln  # whole-name equality on real lines
    assert n >= 1, "capture contains no decoy-account events (was the attack run done?)"


@pytest.mark.parametrize("path", captured("auditd"), ids=lambda p: p.name)
def test_captured_audit(path: Path) -> None:
    ad, grouper, n = DataAuditdAdapter(), AuditGrouper(), 0
    blocks = [b for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() for b in grouper.feed(ln)]
    for b in blocks + grouper.flush():
        ev = normalize(ad, b)
        if ev is not None:
            n += 1
            validate_against_kb(ev)
            assert ev.details["path"] == "/opt/backup/.aws/credentials"  # only the watched file, never the other key
    assert n >= 1, "capture contains no honeytoken read"


@pytest.mark.parametrize("path", captured("cowrie"), ids=lambda p: p.name)
def test_captured_cowrie(path: Path) -> None:
    ad, n = CowrieAdapter(), 0
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        json.loads(ln)  # redaction must keep every line valid JSON
        ev = normalize(ad, ln)
        if ev is not None:
            n += 1
            validate_against_kb(ev)
    assert n >= 1
