"""Python evaluator for Mirage Mesh's Wazuh rule file (FR-A3).

Supports the subset the rules use: ``decoded_as json``, ``field`` regex on dotted JSON paths,
``if_sid`` chains, ``mitre`` ids, rule/outer ``group``s, ``$(field)`` description interpolation.

KNOWN DIFFERENCE (risk R7, docs/known_differences.md): ``matches()`` reports EVERY rule that fires;
real Wazuh emits one alert from the deepest matching rule (see ``deepest()``).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mirage_mesh.kb.loader import KnowledgeBase, default_kb
from mirage_mesh.schema.vocab import LAYER_TO_TYPE

DEFAULT_RULES = Path(__file__).resolve().parents[3] / "deploy" / "wazuh" / "rules" / "mirage_mesh_rules.xml"
LAYER_FIELD = "mirage_mesh.decoy_layer"


@dataclass(frozen=True)
class Rule:
    id: int
    level: int
    if_sids: tuple[int, ...]
    fields: tuple[tuple[str, str], ...]
    decoded_as: str | None
    mitre: tuple[str, ...]
    groups: tuple[str, ...]
    description: str


@dataclass(frozen=True)
class Match:
    rule_id: int
    level: int
    groups: tuple[str, ...]
    mitre: tuple[str, ...]
    description: str
    depth: int


def os_regex(pattern: str) -> re.Pattern[str]:
    """Translate the (small) OS_Regex dialect used by our rules: ``\\.`` is any character."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            n = pattern[i + 1]
            out.append("." if n == "." else "\\" + n)
            i += 2
        else:
            out.append(c)
            i += 1
    return re.compile("".join(out), re.DOTALL)


def _csv(text: str | None) -> list[str]:
    return [p.strip() for p in (text or "").split(",") if p.strip()]


def load_rules(path: Path | str = DEFAULT_RULES) -> list[Rule]:
    root = ET.parse(path).getroot()  # noqa: S314 - our own file
    rules: list[Rule] = []
    for grp in root.iter("group"):
        if "name" not in grp.attrib:
            continue
        outer = tuple(_csv(grp.get("name")))
        for r in grp.findall("rule"):
            rules.append(
                Rule(
                    id=int(r.attrib["id"]),
                    level=int(r.attrib["level"]),
                    if_sids=tuple(int(x) for x in _csv(r.findtext("if_sid"))),
                    fields=tuple((f.attrib["name"], (f.text or "").strip()) for f in r.findall("field")),
                    decoded_as=r.findtext("decoded_as"),
                    mitre=tuple((i.text or "").strip() for i in r.findall("mitre/id")),
                    groups=outer + tuple(g for e in r.findall("group") for g in _csv(e.text)),
                    description=(r.findtext("description") or "").strip(),
                )
            )
    return rules


def flatten(obj: Any, prefix: str = "") -> dict[str, str]:
    """Wazuh-style dotted flattening of decoded JSON (lists are joined with commas)."""
    flat: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            flat.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(obj, list):
        flat[prefix[:-1]] = ",".join(str(x) for x in obj)
    elif obj is not None:
        flat[prefix[:-1]] = str(obj).lower() if isinstance(obj, bool) else str(obj)
    return flat


class RuleSet:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = sorted(rules, key=lambda r: r.id)
        self._patterns = {r.id: [(n, os_regex(p)) for n, p in r.fields] for r in self.rules}

    @classmethod
    def load(cls, path: Path | str = DEFAULT_RULES) -> RuleSet:
        return cls(load_rules(path))

    def matches(self, event: object) -> list[Match]:
        """All rules that fire for a JSON log line (str) or decoded object (dict)."""
        if isinstance(event, str | bytes):
            try:
                event = json.loads(event)
            except ValueError:
                return []
        if not isinstance(event, dict):
            return []
        flat = flatten(event)
        fired: dict[int, int] = {}  # id -> depth
        for r in self.rules:  # ascending ids: parents (lower ids here) are evaluated first
            if r.decoded_as not in (None, "json"):
                continue
            if r.if_sids and not any(s in fired for s in r.if_sids):
                continue
            if all((v := flat.get(n)) is not None and p.search(v) for n, p in self._patterns[r.id]):
                fired[r.id] = 1 + max((fired[s] for s in r.if_sids if s in fired), default=0)
        by_id = {r.id: r for r in self.rules}
        return [
            Match(i, by_id[i].level, by_id[i].groups, by_id[i].mitre,
                  re.sub(r"\$\(([^)]+)\)", lambda m: flat.get(m[1], ""), by_id[i].description), d)
            for i, d in fired.items()
        ]

    def deepest(self, event: object) -> Match | None:
        """What live Wazuh would alert on: the deepest matching rule (EXTENSION: our model of R7)."""
        return self.pick_deepest(self.matches(event))

    @staticmethod
    def pick_deepest(matches: list[Match]) -> Match | None:
        return max(matches, key=lambda m: (m.depth, m.level, m.rule_id), default=None)


def layer_rule_ids(rules: list[Rule]) -> dict[str, int]:
    """Layer -> id of the rule that tests ``^<layer>$`` on the layer field."""
    out: dict[str, int] = {}
    for r in rules:
        for name, pat in r.fields:
            m = re.fullmatch(r"\^(\w+)\$", pat)
            if name == LAYER_FIELD and m and m[1] in LAYER_TO_TYPE:
                out[m[1]] = r.id
    return out


def layer_technique_sets(rules: list[Rule]) -> dict[str, frozenset[str]]:
    """Per-layer ATT&CK ids declared by the layer rules (those testing ``^<layer>$``)."""
    out: dict[str, frozenset[str]] = {}
    for r in rules:
        for name, pat in r.fields:
            m = re.fullmatch(r"\^(\w+)\$", pat)
            if name == LAYER_FIELD and m and m[1] in LAYER_TO_TYPE:
                out[m[1]] = out.get(m[1], frozenset()) | frozenset(r.mitre)
    return out


def consistency_problems(rules: list[Rule], kb: KnowledgeBase | None = None) -> list[str]:
    """FR-C10: rule techniques vs techniques the adapters can produce, both directions."""
    kb = kb or default_kb()
    declared = layer_technique_sets(rules)
    problems = []
    for layer, dtype in LAYER_TO_TYPE.items():
        produced = kb.techniques(dtype)
        got = declared.get(layer)
        if got is None:
            problems.append(f"{layer}: no layer rule found")
            continue
        for t in sorted(produced - got):
            problems.append(f"{layer}: adapters can produce {t} but the rule does not list it")
        for t in sorted(got - produced):
            problems.append(f"{layer}: rule lists {t} but no adapter produces it")
    return problems
