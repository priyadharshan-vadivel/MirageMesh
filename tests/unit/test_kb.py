from pathlib import Path

import pytest

from mirage_mesh.kb.loader import default_kb, load_kb, lookup, validate_against_kb
from mirage_mesh.schema import vocab
from mirage_mesh.schema.errors import KnowledgeBaseError, SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent

EIGHT = {"T1046", "T1059", "T1078", "T1105", "T1110", "T1548", "T1552", "T1595"}


def test_lookup_known_and_unknown() -> None:
    assert lookup("fake_ssh", "ssh_login_failed") == ("high", "credential_access", ("T1110",), "credential_submission")
    assert lookup("fake_ssh", "nope") is None
    assert lookup("decoy_account", "ssh_login_failed") is None  # actions are per decoy


def test_paper_coverage_7_stages_8_techniques() -> None:
    kb = default_kb()
    assert kb.stages() == set(vocab.STAGES)
    assert kb.techniques() == EIGHT
    assert len(kb.items()) == 11


def test_every_decoy_type_total_and_severities_valid() -> None:
    kb = default_kb()
    for t in vocab.DECOY_TYPES:
        assert kb.actions(t)
    assert {e.severity for _, _, e in kb.items()} <= {"medium", "high", "critical"}


def test_table_iii_classification() -> None:
    kb = default_kb()
    classes = {a: e.action_class for _, a, e in kb.items()}
    assert classes == {
        "ssh_connect": "presence", "admin_page_view": "presence",
        "ssh_login_failed": "credential_submission", "auth_failure": "credential_submission",
        "login_attempt": "credential_submission", "sudo_invocation": "credential_submission",
        "ssh_login_success": "auth_success", "session_opened": "auth_success",
        "ssh_command": "command_exec", "ssh_file_download": "command_exec", "file_read": "honeytoken_read",
    }


def test_per_layer_technique_sets_match_table_iv() -> None:
    kb = default_kb()
    assert kb.techniques("fake_ssh") == {"T1046", "T1059", "T1078", "T1105", "T1110"}
    assert kb.techniques("decoy_account") == {"T1078", "T1110", "T1548"}
    assert kb.techniques("fake_login") == {"T1110", "T1595"}
    assert kb.techniques("honeytoken_file") == {"T1552"}


@pytest.mark.parametrize("mutation", [
    ('severity = "critical"', 'severity = "low"'),
    ('action_class = "honeytoken_read"', 'action_class = "presence"'),  # misclassified row
    ('action_class = "honeytoken_read"', 'action_class = "bogus"'),
    ('stage = "collection"', 'stage = "weaponization"'),
    ('techniques = ["T1552"]', 'techniques = ["T1552.001"]'),
    ('techniques = ["T1552"]', "techniques = []"),
    ("[honeytoken_file.file_read]", "[mystery.file_read]"),
])
def test_malformed_kb_rejected(tmp_path: Path, mutation: tuple[str, str]) -> None:
    text = Path(__file__).parents[2].joinpath("src/mirage_mesh/kb/knowledge_base.toml").read_text(encoding="utf-8")
    assert mutation[0] in text
    p = tmp_path / "kb.toml"
    p.write_text(text.replace(*mutation), encoding="utf-8")
    with pytest.raises(KnowledgeBaseError):
        load_kb(p)


def test_missing_decoy_type_or_unreadable(tmp_path: Path) -> None:
    p = tmp_path / "kb.toml"
    p.write_text("[fake_ssh.a]\nseverity='high'\nstage='discovery'\ntechniques=['T1059']\n")
    with pytest.raises(KnowledgeBaseError):
        load_kb(p)
    with pytest.raises(KnowledgeBaseError):
        load_kb(tmp_path / "absent.toml")


def test_validate_against_kb() -> None:
    base = dict(decoy_id="d", decoy_layer="network", decoy_type="fake_ssh")
    good = DecoyAlertEvent(**base, event_action="ssh_login_failed", severity="high",
                           kill_chain_stage="credential_access", mitre_techniques=("T1110",))
    validate_against_kb(good)
    for bad in (
        DecoyAlertEvent(**base, event_action="made_up", severity="high"),
        DecoyAlertEvent(**base, event_action="ssh_login_failed", severity="medium",
                        kill_chain_stage="credential_access", mitre_techniques=("T1110",)),
    ):
        with pytest.raises(SchemaValidationError):
            validate_against_kb(bad)
