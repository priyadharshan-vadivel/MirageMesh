"""M1: profile generation and redaction."""
import random
import re

import pytest

from mirage2 import profiles, schema
from mirage2.rotation import layer_logic


def gen(layer, g=1, previous=None, seed=3, avoid=None):
    return profiles.generate(layer, g, previous=previous, rng=random.Random(seed), avoid=avoid)


@pytest.mark.parametrize("layer", schema.LAYERS)
def test_common_profile_fields(layer):
    p = gen(layer, 7)
    assert p["layer"] == layer and p["generation"] == 7
    assert p["decoy_id"] == f"{layer}-g0007"
    assert p["created_at"].endswith("Z")


@pytest.mark.parametrize("layer", schema.LAYERS)
def test_sample_event_of_profile_is_valid(layer):
    p = gen(layer, 2)
    ev = layer_logic(layer).sample_event(p, host="node1")
    assert schema.validate_event(ev) == []
    assert ev["decoy_id"] == p["decoy_id"]


@pytest.mark.parametrize("seed", range(20))
def test_network_profile_is_believable(seed):
    p = gen("network", 1, seed=seed)
    persona = next(x for x in profiles.PERSONAS if x["banner"] == p["banner"])
    assert p["os"] == persona["os"] and p["kernel"] == persona["kernel"]
    assert p["banner"].startswith("SSH-2.0-OpenSSH_")
    assert re.fullmatch(r"[a-z]+(-[a-z0-9]+)+", p["hostname"])
    assert p["port"] in profiles.SSH_PORTS
    assert len(p["credentials"]) >= 2
    for c in p["credentials"]:
        assert len(c["password"]) >= 10


def test_network_rotation_changes_port_and_passwords():
    a = gen("network", 1, seed=1)
    for seed in range(30):
        b = gen("network", 2, previous=a, seed=seed)
        assert b["port"] != a["port"]
        assert {c["password"] for c in a["credentials"]}.isdisjoint(
            {c["password"] for c in b["credentials"]})


@pytest.mark.parametrize("seed", range(20))
def test_system_accounts_are_safe_and_from_pool(seed):
    p = gen("system", 1, seed=seed)
    assert 1 <= len(p["accounts"]) <= 2
    for a in p["accounts"]:
        assert a["name"] in profiles.ACCOUNT_POOL
        assert a["shell"] == "/usr/sbin/nologin"
        assert a["password_locked"] is True and a["sudo"] is False and a["groups"] == []


@pytest.mark.parametrize("seed", range(20))
def test_system_rotation_picks_different_accounts(seed):
    a = gen("system", 1, seed=seed)
    b = gen("system", 2, previous=a, seed=seed + 100)
    assert {x["name"] for x in a["accounts"]}.isdisjoint({x["name"] for x in b["accounts"]})


@pytest.mark.parametrize("seed", range(20))
def test_software_route_changes(seed):
    a = gen("software", 1, seed=seed)
    b = gen("software", 2, previous=a, seed=seed + 1, avoid={"routes": {"/admin"}})
    assert a["route"] in profiles.WEB_ROUTES and b["route"] in profiles.WEB_ROUTES
    assert b["route"] not in (a["route"], "/admin")
    assert b["template"] in profiles.WEB_TEMPLATES
    assert len(profiles.WEB_TEMPLATES) >= 3


@pytest.mark.parametrize("seed", range(20))
def test_data_honeytoken_path_changes_and_looks_real(seed):
    a = gen("data", 7, seed=seed)
    b = gen("data", 8, previous=a, seed=seed + 1)
    assert a["path"] != b["path"] and b["path"].startswith("/")
    assert b["audit_key"] == "mirage_g0008"
    assert b["content"] and b["content"] != a["content"]


def test_aws_honeytoken_has_aws_shaped_fake_keys():
    for seed in range(40):
        p = gen("data", 1, seed=seed)
        if p["kind"] == "aws":
            assert re.search(r"aws_access_key_id = AKIA[A-Z2-7]{16}\n", p["content"])
            assert re.search(r"aws_secret_access_key = [A-Za-z0-9/+]{40}\n", p["content"])
            return
    pytest.fail("no aws profile generated in 40 seeds")


def test_redact_hides_generated_secrets():
    net = gen("network")
    data = gen("data")
    shown = profiles.redact(net)
    assert all(c["password"] == "********" for c in shown["credentials"])
    assert profiles.redact(data)["content"] == "********"
    assert net["credentials"][0]["password"] != "********"  # original untouched


@pytest.mark.parametrize("seed", range(20))
def test_software_login_page_template_changes_on_rotation(seed):
    a = gen("software", 1, seed=seed)
    b = gen("software", 2, previous=a, seed=seed + 50)
    assert b["template"] != a["template"]


@pytest.mark.parametrize("seed", range(20))
def test_network_banner_changes_on_rotation(seed):
    a = gen("network", 1, seed=seed)
    b = gen("network", 2, previous=a, seed=seed + 7)
    assert b["banner"] != a["banner"] and b["hostname"] != a["hostname"]
