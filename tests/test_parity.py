"""M4: ATT&CK parity (section 8). Every technique used anywhere must be in the
schema vocabulary, and every schema technique must be used."""
import re
from pathlib import Path

import pytest

from mirage2 import schema
from mirage2.pipeline import Pipeline
from mirage2.rotation import data as data_logic
from mirage2.rotation import network as net_logic
from mirage2.rotation import system as sys_logic
from mirage2.selector import load_roles
from mirage2.sinks import read_jsonl
from mirage2.web import RouteTable, create_app

ROOT = Path(__file__).resolve().parents[1]
VOCAB = set(schema.TECHNIQUES)


@pytest.fixture(scope="module")
def roles():
    return load_roles(ROOT / "config" / "roles.yaml")


def technique_of(event_type):
    return schema.EVENT_TYPES[event_type].technique


def web_techniques(tmp_path):
    """Run the real Flask decoy through GET, failed logins and brute force."""
    pipe = Pipeline(tmp_path)
    app = create_app(RouteTable({"/p": {"decoy_id": "software-g0001", "template": "corporate_sso"}}),
                     pipe, host="h", web_cfg={"brute_force_failures": 5, "rate_limit_per_minute": 100})
    c = app.test_client()
    c.get("/p")
    for i in range(5):
        c.post("/p", data={"username": "a", "password": f"x{i}"})
    return {e["technique_id"] for e in read_jsonl(pipe.events_path)}


def adapter_techniques(tmp_path):
    out = {technique_of(t) for t in net_logic._EVENT_MAP.values()}
    out |= {technique_of(t) for _, t in sys_logic._PATTERNS}
    lines = ['type=SYSCALL msg=audit(1.0:1): pid=5 uid=0 comm="cat" key="mirage_g0001"',
             'type=PATH msg=audit(1.0:1): item=0 name="/x"']
    out |= {e["technique_id"] for e in data_logic.audit_lines_to_events(lines, "h", selftests=[])}
    return out | web_techniques(tmp_path)


def test_roles_weights_use_only_schema_techniques_and_all_of_them(roles):
    for role, weights in roles.weights.items():
        assert set(weights) == VOCAB, role


def test_coverage_uses_only_schema_techniques_and_covers_all(roles):
    used = set().union(*roles.coverage.values())
    assert used <= VOCAB and used == VOCAB


def test_coverage_of_each_layer_is_possible_in_the_schema(roles):
    for layer, techs in roles.coverage.items():
        allowed = {r.technique for r in schema.EVENT_TYPES.values() if layer in r.layers}
        assert set(techs) <= allowed, layer


def test_adapters_emit_only_schema_techniques_and_every_one_of_them(tmp_path):
    emitted = adapter_techniques(tmp_path)
    assert emitted <= VOCAB
    assert emitted == VOCAB, f"never emitted by any adapter: {VOCAB - emitted}"


def test_wazuh_rules_use_only_schema_techniques():
    # wazuh/ has no rule files until M7; this check covers them as soon as they exist
    found = set()
    for f in (ROOT / "wazuh").rglob("*.xml"):
        found |= set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", f.read_text()))
    assert found <= VOCAB, found - VOCAB
