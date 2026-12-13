# Known differences: this repository's models vs. live Wazuh

Recorded per review instruction (T10). The rule design is NOT changed (no EXTENSION to the rules).

1. **Matched rules (risk R7).** `RuleSet.matches()` returns every rule that fires (e.g. 100200,
   100201 and 100210 for a critical network event). Live Wazuh emits ONE alert per event, from the
   deepest matching rule (here 100210 for critical events). That alert carries 100210's own data,
   which has no `<mitre>` block, so per-layer ATT&CK ids may be absent from critical alerts on the
   dashboard. `RuleSet.deepest()` models this; `tests/consistency/test_kb_rules.py` pins it.
   Whether critical alerts should keep the layer tags is open question Q8 (not decided).
   The paper's harness evaluated each rule separately and would not have shown this.
2. **Regex dialect.** The evaluator translates a subset of Wazuh's OS_Regex (`\.` = any char,
   `^`, `$`, alternation) to Python `re`. Equivalence with real Wazuh is only checked in T14
   (`wazuh-logtest` over every corpus event; risk R11).
3. **Field naming.** Rules refer to `mirage_mesh.*`; live Wazuh JSON-decodes under `data.` and
   the exact path/typing of numbers and arrays in the alert JSON must be confirmed on the installed
   version (T14, R8). The evaluator flattens lists with commas and stringifies scalars.
4. **Active-response message.** The harness builds a stand-in AR message in the shape sketched in
   PLAN 11.6 (`parameters.alert.data.mirage_mesh`); real shape is confirmed in T14.
5. **Rule levels** (8 / 10 / 13) are placeholders (Q10).
6. **Auth-log whole-name matching** is stricter than the plan's `\b<account>\b`: it compares the
   captured user name for equality, so `backup-admin-2` and `dev-backup-admin` (which `\b` would
   match because `-` is a non-word character) are also rejected.
