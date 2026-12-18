# Mirage Mesh: research analysis and project development plan

> **Note (December 2026).** This is the original implementation plan, written before T15. Paper figures quoted here are from the submitted manuscript; the camera-ready paper (ICSACS 2026) and the measured results are in [reproduction.md](reproduction.md).

Dec 13, 2026 · @Priyanwaram

## Research understanding summary (please confirm)

Mirage Mesh is a deception framework for a single Linux host. Its real contribution is not a new decoy but a **shared event format**: four very different decoys all convert what they see into one 13-field record, the DecoyAlertEvent. Because of that, one Wazuh ruleset and one Python response pipeline handle all four decoys with no decoy-specific code.

**What the system is made of**

| Layer | Decoy | What the adapter reads | ATT&CK techniques (Table IV) |
| --- | --- | --- | --- |
| Network | Cowrie SSH honeypot, unmodified | Cowrie's JSON event log | T1046, T1059, T1078, T1105, T1110 |
| System | Decoy admin account ("backup-admin", Fig. 1) | Host authentication log, whole-word match | T1078, T1110, T1548 |
| Software | Flask fake admin page, no backend | In-process request handler | T1110, T1595 |
| Data | Honeytoken credential file | auditd records carrying a watch key | T1552 |

**How it works, in one pass**

1. Each decoy's adapter parses its native log line. If the action is not in that decoy's curated list, the line is thrown away (Algorithm 1, step 2).
2. A curated knowledge base maps each recognised action to a severity, one of 7 kill-chain stages and a set of ATT&CK techniques (8 techniques in total).
3. The adapter builds and validates the DecoyAlertEvent, then appends it as one JSON line to that decoy's log and calls fsync.
4. Wazuh reads the log and decodes the JSON automatically. Rule 100200 fires on any Mirage Mesh event, rules 100201 to 100204 add the per-layer tags, and rule 100210 escalates critical events.
5. Wazuh's active response passes the alert to `handler.py`. That script runs the same steps for every layer: validate, format, log, notify. Invalid input is dropped (fail closed), and a notifier error is logged instead of crashing the pipeline (Algorithm 2).
6. An automated test checks that the techniques in the Wazuh rules match the techniques the adapters can produce.
7. The authors score each run with a Deception Effectiveness Metric (DEM). DEM is an equally weighted average of five measures, each between 0 and 1: layer coverage, kill-chain coverage, interaction depth, 1 minus normalised latency, and 1 minus false-positive rate.

**What the evaluation actually shows**

The authors ran a test harness, not a live deployment. The harness runs the production adapters, emitter, rule file, handler, pipeline and notifier. Cowrie, auditd and the Wazuh agent were replaced by captured samples of their output, and Wazuh's own daemons were replaced by stand-ins. The attack corpus has 171 events from 12 sessions (65 network, 65 system, 27 software, 14 data). The benign corpus has 1,050 observations, 150 of them lookalike account names.

Results: all 171 attack events matched their rules, 0 of the 1,050 benign observations produced an event (an upper bound of about 0.29% at 95% confidence), mean chain latency was 0.88 ms, DEM was 0.946, and 109 tests passed. I re-did the paper's arithmetic and every figure checks out: ID = 0.732, DEM = 0.946, the rule-of-three bound, the per-stage latencies adding to 0.88 ms, and the throughput.

**What it deliberately does not do:** block or contain attackers, learn from data, rotate decoys, cover more than one host, or run against live traffic.

**Five things in the paper that affect implementation** (Section 13 gives the details):

- The paper does not publish the full list of actions each decoy recognises. Eleven actions come from Listing 1, Fig. 2 and Table IV, with names and triggers taken from each tool's documentation.
- The corpora, harness and rules are only "available from the authors on request", so we have to rebuild them.
- The paper never says how an attacker who is inside Cowrie's emulated shell could trigger an auditd read of a real file on the host (Fig. 2, steps 6 to 10). This decides how the system and data layers have to be deployed safely.
- The Fig. 2 image I was given starts at step 4. Steps 1 to 3 are cut off.
- In Listing 1, `schema_version` sits outside the `mirage_mesh` object, but Table II lists it as a schema field.

## 1. Executive summary

The project is technically feasible and needs no GPU, no machine learning and no external dataset. The plan is to rebuild Mirage Mesh as an open, fully tested reference implementation, check it against the paper's harness results, and then deploy it in an isolated two-VM lab running real Wazuh.

- **What we build first** is the paper's contribution: the DecoyAlertEvent schema, the knowledge base, the four adapters, the emitter, the Wazuh rules with their consistency test, the decoy-agnostic handler and pipeline, and the evaluation harness with DEM. All of this can be built and tested on one laptop with no services installed.
- **What we build second** is the live lab: Cowrie, auditd, the decoy account, the Flask decoy and a Wazuh agent on one VM, and a Wazuh server with its dashboard on another. This step tests what the paper did not: real log tailing, real active response and real end-to-end latency.
- **What "reproduced" means here.** The paper's corpora are not public, so we will rebuild them to the paper's description. Counts such as 171 and 1,050 can be matched by design. Layer coverage, kill-chain coverage and interaction depth depend only on how the corpus is built, so matching them proves little. The claims that genuinely test the code are: 100% rule matching, lossless active-response round trips, zero false positives against adversarial lookalikes, the consistency test, and latency and throughput in the same range on comparable hardware.
- **Main risks**: (1) the system-layer decoy account needs a safe design so it does not hand an attacker a real shell; (2) the paper's 0.88 ms latency leaves out Wazuh's own log tailing and transport, so live latency will be much higher; (3) the paper does not give the full action vocabulary. Section 13 covers all of these.
- **Rough effort (my estimate, not from the paper):** about 4 to 5 weeks for one developer to finish the reproduction (Stages 1 to 3, 5 to 7), and another 2 to 3 weeks for the live lab, integration and documentation.

## 2. Research paper analysis

The paper aims to make multi-layer deception cheap to run by giving every decoy one shared format, so that detection and response are written once (Sections I, III-B).

### 2.1 Research overview

- **Topic:** defensive cyber deception, also called deception-in-depth, on a single Linux host.
- **Problem:** once an attacker logs in with valid credentials, their activity looks like normal administration, so signature- and anomaly-based monitoring has little to go on (Section I). Decoys solve this because any touch on a decoy is suspicious by definition.
- **Why it matters:** a single decoy is a single point of failure. Spreading many different decoys across a host helps, but each one logs in its own format, so detection and response code grows with every decoy the defender adds (Section I, refs \[2\], \[3\], \[4\]).
- **Main contribution:** solving that growth problem at the level of how events are represented, not at the level of deployment or placement (Section II, Table I).

### 2.2 Problem and gap

- **Weaknesses of existing approaches:** attackers can fingerprint static decoys (\[7\] to \[9\]); orchestration systems such as SODA \[2\] automate deployment but do not report a unified event schema; placement and selection work (\[11\], \[12\]) decides where and which decoys to deploy, not how their events are handled.
- **The gap the paper fills:** representing multi-layer deception in one event schema with one response path, and checking automatically that the knowledge base is consistent (Section II, last paragraph).

### 2.3 Objectives

| Type | Objective | Paper reference |
| --- | --- | --- |
| Primary | Deploy four different decoys (network, system, software, data) on one Linux host | Sec. I, III, Table IV |
| Primary | Define one decoy-agnostic DecoyAlertEvent schema | Sec. IV, Table II |
| Primary | Build one detection ruleset and one response pipeline with no per-layer branching | Sec. IV (Alg. 2), V |
| Primary | Map actions to severity, kill-chain stage and ATT&CK in an auditable, test-checked knowledge base | Sec. I, IV, V |
| Secondary | Define a bounded Deception Effectiveness Metric (DEM) | Sec. VI |
| Secondary | Evaluate the whole chain for coverage, fidelity, false positives and latency | Sec. VII |
| Secondary | Keep adapters small: about 89 lines each against a 406-line shared tier | Sec. III-B |

**Expected outcomes the paper reports:** 4/4 layers, 7/7 stages, 8 techniques, 171/171 rule matches, 79/79 critical events escalated, 171/171 round trips and notifications, 0 false positives in 1,050, 0.88 ms mean latency (1.66 ms p95), 2,610 to 2,693 events/s, DEM 0.946, 109 tests (Tables V to VII).

### 2.4 Proposed solution, component by component

| Component | What it does | How it contributes |
| --- | --- | --- |
| Cowrie SSH decoy | Emulates an SSH service and logs connections, logins, commands and downloads as JSON | Network-layer view: reconnaissance through to delivery |
| Decoy admin account | A real host account with no legitimate use | System-layer view: credential use and privilege escalation |
| Flask fake admin page | A login page with no backend. It records the attempted username and never the password | Software-layer view: web reconnaissance and credential stuffing |
| Honeytoken file | A bait credential file watched by an auditd rule with a unique key | Data-layer view: credential collection |
| Adapters | A pure function from native observation to DecoyAlertEvent (Alg. 1) | Keeps everything decoy-specific above the schema |
| Knowledge base M\_d | A total function from recognised action to (severity, stage, techniques) | Auditable decision logic with no training data |
| Emitter | Validates the event, serialises it, appends it to the decoy's log and calls fsync | Events survive if the decoy process is killed |
| Wazuh rules | Rule 100200 base, 100201 to 100204 per layer, 100210 critical escalation | One ruleset, written over normalised fields |
| Active response + handler.py | Passes the alert JSON to the pipeline on stdin | One response entry point |
| AlertPipeline | Validate, format, log, notify. Fails closed and isolates notifier errors (Alg. 2) | Decoy-agnostic response |
| Consistency test | Fails if the rules and the adapters disagree on techniques | Stops the rules and the knowledge base drifting apart without anyone noticing |
| Evaluation model | LC, KC, ID, NL, FPR combined into DEM (Eqs. 1 to 6) | Measures the framework instead of counting alerts |

### 2.5 Technical methodology in plain language

**Inputs:** native log lines (Cowrie JSON, auth.log, auditd) and HTTP requests to the Flask decoy. **Processing:** parse, filter by known actions, look up the knowledge base, add context, validate, write. Then Wazuh rule matching, active response, pipeline. **Outputs:** per-decoy JSON-lines logs, Wazuh alerts with ATT&CK tags on the dashboard, an orchestration log and notifications. **Dependencies:** kernel audit subsystem, Wazuh agent and manager, Cowrie, Python.

Severity follows how deep the interaction went (Table III): a bare connection or page view is **medium**; a credential submission or failed login is **high**; a successful decoy login, a command in the decoy shell or a honeytoken read is **critical**.

The seven observable stages come from the 18-phase Unified Kill Chain \[17\]: reconnaissance, delivery, exploitation, credential access, discovery, privilege escalation and collection. Weaponization and lateral movement cannot be seen from a host decoy (Section VI).

Section 5 gives the equations and the algorithm-to-module mapping.

### 2.6 What is new and what is reused

| Element | Authors' contribution or existing technology |
| --- | --- |
| Cowrie, auditd, Wazuh, Flask, the ATT&CK and Unified Kill Chain taxonomies | Existing, used unmodified |
| The idea of deception-in-depth and the four-layer split | Existing (Zhang and Thing \[1\]) |
| DecoyAlertEvent schema and the adapter-per-decoy pattern | **New** |
| Decoy-agnostic pipeline with fail-closed handling | **New** as a combination; the parts are standard practice |
| Curated knowledge base checked by an automated consistency test | **New** |
| DEM and its five bounded measures | **New**. The authors say it is for comparing configurations, not externally validated (Sec. VII-C) |

**Must be reproduced to validate the paper:** the schema and its validation, the knowledge base and its consistency test, the four adapters with their false-positive safeguards, rules that match normalised fields, a lossless active-response round trip, fail-closed handling, DEM, and the latency and throughput measurements.

### 2.7 Reported numbers I recalculated

| Claim | Recalculation | Status |
| --- | --- | --- |
| ID = 0.732 | (26 × 0.25 + 66 × 0.60 + 79 × 1.00) / 171 = 125.1 / 171 = 0.7316 | Consistent |
| DEM = 0.946 | 0.2 × (1 + 1 + 0.999 + 0.732 + 1) = 0.9462 | Consistent |
| NL = 0.001 | 0.88 ms / 1,000 ms = 0.00088 | Consistent |
| FP bound ≤ 0.29% | 3 / 1,050 = 0.286% (rule of three) | Consistent |
| Mean chain latency 0.88 ms | 0.52 + 0.06 + 0.03 + 0.07 + 0.20 = 0.88 | Consistent |
| About 2,630 events/s | 1 / 0.38 ms = 2,632 events/s | Consistent |
| 171 events | 65 + 65 + 27 + 14 = 171, and 26 + 66 + 79 = 171 | Consistent |

### 2.8 Inconsistencies and gaps in the paper

- Listing 1 nests `schema_version` outside the `mirage_mesh` object, while Table II and Fig. 1 ("13 fields") treat it as part of the event.
- Section VII-B says the per-layer event counts "follow from how many distinct actions each layer's knowledge base recognizes". In fact the counts depend on how the corpus was built, not on the size of the knowledge base.
- In Fig. 2 an attacker inside Cowrie (emulated) goes on to open a session in the real auth.log and trigger a real auditd read. The paper never explains how one attacker moves between the emulated shell and the real host.
- Section III says the honeytoken is "a credential file used by the Cowrie service". That wording is unclear about where the file lives.
- The paper names only part of the action vocabulary, and T1110 maps to credential access in one layer and exploitation in another. That is allowed, but it should be stated as deliberate.
- The line "406 source lines each" in Section III-B is garbled. It most likely means 406 lines for the whole shared tier.

## 3. Problem statement, objectives and project definition

**Proposed title:** Mirage Mesh RI: a reproducible reference implementation of multi-layer cyber deception for Linux.

**Overview.** A Python package plus deployment configuration that runs four decoys on one Linux host, normalises their events into DecoyAlertEvent, detects them with one Wazuh ruleset and responds through one decoy-agnostic pipeline. It ships with a test harness that measures the paper's metrics.

**Problem statement.** Defenders who run several decoys end up writing separate detection and response logic for each one. The project needs to show, in working and tested code, that one schema and one pipeline can serve every decoy without losing accuracy and without adding false positives.

**Project objectives**

1. Implement the schema, knowledge base, four adapters, emitter, rules, handler and pipeline exactly as the paper describes them (Sections III to V).
2. Rebuild the attack and benign corpora to the paper's description (Section VII-A) and run the full-chain harness.
3. Compute LC, KC, ID, NL, FPR and DEM, plus latency and throughput, and compare them with Tables V to VII.
4. Deploy the framework in an isolated lab with live Wazuh, and report live latency as a **separate, new** measurement.
5. Write documentation good enough for a third party to reproduce every figure.

**Scope**

| In scope | Out of scope (as in the paper, or future work in Section VIII) |
| --- | --- |
| Four decoys on one host | Blocking, throttling or containment |
| Knowledge base for 7 stages and 8 techniques | Machine-learned detection |
| Wazuh rules, active response, dashboard view | Decoy rotation and adaptive response |
| Console and file notifiers | Multi-host deployment (optional later stretch) |
| Harness, corpora, metrics, benchmarks | Exposure to live internet traffic or production hosts |
| Isolated two-VM lab deployment | Studying how long decoys survive attacker scrutiny |

**Expected functionality:** any touch on any decoy produces exactly one validated event with the right severity, stage and techniques. That event raises the right Wazuh alerts and reaches the notifier. Unrelated host activity produces nothing.

**Target users:** SOC analysts and blue-team engineers who want low-noise, high-confidence alerts; security researchers and students reproducing or extending the paper; and the paper's own authors as reviewers.

**Final deliverables:** source repository, tests, corpora and harness, Wazuh/auditd/Cowrie/systemd configuration, a lab setup guide, a reproduction report comparing our results with Tables V to VII, and an architecture and operations guide (Section 14).

## 4 and 8. Proposed solution and functional requirements

The core requirements (FR-C) are the paper's contribution and must all be finished before anything else. Supporting requirements make them operable, advanced requirements reproduce the evaluation, and optional ones are clearly marked as not from the paper.

### 4.1 Core functionalities

| ID | Functionality | Purpose | Expected behaviour | Ref |
| --- | --- | --- | --- | --- |
| FR-C1 | DecoyAlertEvent model and validator | One shared record | Rejects unknown layer, type, severity or stage, a bad port or a non-T#### technique ID. Fills in timestamp (ISO-8601 UTC) and schema\_version 1.0 | Table II |
| FR-C2 | Knowledge base M\_d | Auditable decisions | A total function per decoy from action to (severity, stage, techniques). Unknown actions return nothing | Sec. IV, Tables III-IV |
| FR-C3 | Generic normaliser | One shared normalisation algorithm | Parse, then filter, look up, add context, validate, emit. Raises SchemaValidationError on an invalid event | Alg. 1 |
| FR-C4 | Emitter | Durable output | One JSON line per event appended to the per-decoy log, then fsync | Alg. 1 step 7 |
| FR-C5 | Network adapter | Cowrie layer | Maps Cowrie JSON events to network actions. Never modifies Cowrie | Sec. V |
| FR-C6 | System adapter | Decoy account layer | Matches auth.log lines for the decoy account on word boundaries only, so backup-administrator does not match | Sec. V, VII-A |
| FR-C7 | Software decoy | Fake admin page | GET shows the login form; POST always fails. Records the attempted username, never the password. Uses the socket peer address, never X-Forwarded-For | Sec. V |
| FR-C8 | Data adapter | Honeytoken layer | Accepts only audit records with the honeytoken key. Takes uid= separately from auid= and euid= | Sec. V |
| FR-C9 | Wazuh ruleset | One detection path | Rule 100200 base, 100201-100204 per layer with ATT&CK tags, 100210 for severity critical | Sec. V, Fig. 1 |
| FR-C10 | Consistency test | Keep rules and knowledge base aligned | Fails if any rule lists a technique no adapter produces, or the reverse | Sec. V |
| FR-C11 | Active-response handler | One entry point | Reads the Wazuh AR JSON from stdin and rebuilds the event with layer, action and techniques intact | Alg. 2, Fig. 1 |
| FR-C12 | AlertPipeline | Decoy-agnostic response | Validate, format, log, notify. Drops invalid input (fail closed). A notifier exception is logged and returns notified=false. No branching on layer | Alg. 2 |

### 4.2 Supporting functionalities

| ID | Functionality | Purpose | Expected behaviour |
| --- | --- | --- | --- |
| FR-S1 | Notifiers (console, file) | Paper's notifier backends | Pluggable interface; backend chosen in config |
| FR-S2 | Log tailers for adapters | Feed live logs into the adapters | Follows files through log rotation; remembers its read offset across restarts |
| FR-S3 | Configuration | Per-deployment settings | Decoy names, paths, watch key, ports and notifier set in one file and validated on start-up |
| FR-S4 | Honeytoken generator | Plausible bait | Writes a fake credential file with invalid keys and records its path and watch key |
| FR-S5 | Deployment configs | Repeatable lab | Cowrie config, auditd rule, Wazuh localfile and active-response blocks, systemd units |
| FR-S6 | Dashboard view | Central visibility | Wazuh dashboard filter by rule group and per-layer tag (built-in Wazuh, nothing custom) |

### 4.3 Advanced functionalities (reproduce the evaluation)

| ID | Functionality | Purpose | Expected behaviour |
| --- | --- | --- | --- |
| FR-A1 | Corpus generators | Rebuild the paper's corpora | Attack corpus of 12 sessions covering all actions, stages and techniques; benign corpus of 1,050 observations in the categories of Sec. VII-A |
| FR-A2 | Full-chain harness | Repeat Sec. VII-A | Runs production code from adapter to notifier. Only Wazuh's daemons are replaced |
| FR-A3 | Python rule evaluator | Test the rule XML without Wazuh | Evaluates our own rule file against decoded events; cross-checked against wazuh-logtest |
| FR-A4 | Metrics module | Eqs. 1-6 | Computes LC, KC, ID, NL, FPR and DEM with configurable weights and τ |
| FR-A5 | Latency and throughput benchmarks | Tables VII and VI | Per-stage mean and p95; events per second over runs of 2,000 / 2,000 / 10,000 events |
| FR-A6 | Reproduction report | Comparison | Markdown/HTML table of our values beside the paper's, with environment details |

### 4.4 Optional enhancements (not in the paper; clearly labelled)

| ID | Enhancement | Why it might help |
| --- | --- | --- |
| FR-O1 | Live end-to-end latency probe | Measures the real Wazuh path the paper left out |
| FR-O2 | Email or webhook notifier | More practical alerting; drops into the FR-S1 interface |
| FR-O3 | Naive-matcher baseline | Shows the false positives that whole-word matching prevents |
| FR-O4 | Per-decoy baseline pipeline | Replaces the paper's estimated 1,600 lines with a measured number |
| FR-O5 | Multi-host agents | First step towards the multi-host work in Section VIII |
| FR-O6 | CI pipeline | Runs tests and the harness on every commit |

## 5. Technical methodology and algorithm-to-implementation mapping

Every paper element below maps to exactly one module and one test file, and the implementation keeps the meaning of each equation and algorithm unchanged.

### 5.1 Knowledge base (11 actions)

"Confirmed" means the action name and mapping appear in Listing 1 or Fig. 2. "Approved (Q1)" means the stage and technique come from Table IV, and the action name and native trigger follow each tool's documentation and were approved by the authors.

| Decoy | Action | Native trigger | Severity | Stage | ATT&CK | Basis |
| --- | --- | --- | --- | --- | --- | --- |
| Network | ssh\_connect | cowrie.session.connect | medium | reconnaissance | T1046 | Approved (Q1) |
| Network | ssh\_login\_failed | cowrie.login.failed | high | credential\_access | T1110 | Confirmed (Listing 1) |
| Network | ssh\_login\_success | cowrie.login.success | critical | credential\_access | T1078 | Confirmed (Fig. 2) |
| Network | ssh\_command | cowrie.command.input | critical | discovery | T1059 | Confirmed (Fig. 2) |
| Network | ssh\_file\_download | cowrie.session.file\_download | critical | delivery | T1105 | Approved (Q1) |
| System | auth\_failure | sshd/su "Failed password" for the decoy account | high | credential\_access | T1110 | Approved (Q1) |
| System | session\_opened | pam\_unix "session opened for user" | critical | credential\_access | T1078 | Confirmed (Fig. 2) |
| System | sudo\_invocation | sudo line with the decoy account as the user | high | privilege\_escalation | T1548 | Confirmed (Fig. 2) |
| Software | admin\_page\_view | GET /admin | medium | reconnaissance | T1595 | Confirmed (Fig. 2) |
| Software | login\_attempt | POST /admin | high | exploitation | T1110 | Confirmed (Fig. 2) |
| Data | file\_read | auditd SYSCALL with key=honeytoken key | critical | collection | T1552 | Confirmed (Fig. 2) |

The network rows taken from Cowrie use Cowrie's standard event IDs. These 11 rows (12 if Fig. 2 steps 1 to 3 add one more) cover all 7 stages and all 8 techniques, which matches the paper's coverage claim. The technique IDs must be checked against ATT&CK Enterprise v20.0, the version the paper cites.

### 5.2 Equations (Section VI), unchanged

E is the set of validated events in one run, L the deployed layers, and S the seven reference stages. E\_l and E\_s are the events for layer l and for stage s.

```latex
LC = \frac{|\{\, l \in L : E_l \neq \emptyset \,\}|}{|L|} \qquad (1)
```

```latex
KC = \frac{|\{\, s \in S : E_s \neq \emptyset \,\}|}{|S|} \qquad (2)
```

```latex
ID = \frac{1}{|E|} \sum_{e \in E} w(\mathrm{action}(e)), \quad w = 0.25\ (\text{medium}),\ 0.60\ (\text{high}),\ 1.00\ (\text{critical}) \qquad (3)
```

```latex
NL = \min\!\left(1,\ \frac{1}{|E|\,\tau} \sum_{e \in E} d(e)\right) \qquad (4)
```

```latex
FPR = \frac{FP}{FP + TN} = \frac{FP}{|B|} \qquad (5)
```

```latex
DEM = w_1 LC + w_2 KC + w_3 (1 - NL) + w_4 ID + w_5 (1 - FPR), \quad w_i \ge 0,\ \sum_i w_i = 1 \qquad (6)
```

Implementation rules: if E is empty, ID and NL are undefined, so the code raises an error instead of returning 0. The weights are checked to be non-negative and to add up to 1 (within 1e-9). τ defaults to 1 s. d(e) is measured from when the native observation is injected to when the notifier returns. A "low" severity exists in the schema vocabulary but has no weight in Eq. 3, so the code rejects it in ID until the authors say how to handle it (open question Q4).

### 5.3 Mapping table

| Paper element | Implementation requirement | Input | Processing logic | Output | Module | Testing approach |
| --- | --- | --- | --- | --- | --- | --- |
| Table II schema | Frozen dataclass plus validator | dict or kwargs | Required fields, closed vocabularies, port 0-65535, technique regex, timestamp and version auto-filled | DecoyAlertEvent or SchemaValidationError | schema/event.py, schema/vocab.py | Property tests over each field, golden test against Listing 1 |
| Table III, IV, M\_d | Knowledge base file plus loader | kb/knowledge\_base.toml | Load, check closed vocabularies, check totality over each decoy's action list | lookup(decoy, action) returning (sev, stage, techs) or None | kb/ | Totality and closure tests; 7 stages and 8 techniques present |
| Algorithm 1 | normalize() shared by all adapters | raw r, adapter d | Steps 1-8 in order; discard outside the knowledge base domain | event or None | adapters/base.py | Step-by-step unit tests with a fake adapter |
| Alg. 1 step 7 | Durable append | event | json.dumps (compact, sorted keys), write, flush, os.fsync | One line in the per-decoy log | emitter.py | Kill-after-write test, concurrent-append test |
| Listing 1 envelope | Top-level `mirage_mesh` key | event | Wrap the fields; schema\_version placement per Q5 | JSON line | emitter.py | Golden-file test |
| Network adapter | Cowrie JSON parser | Cowrie event line | eventid lookup; context from src\_ip, src\_port, username, session, input or url | event | adapters/network\_cowrie.py | Fixtures for each eventid; unknown eventid discarded |
| System adapter | auth.log parser | syslog line | Regex with `\b<account>\b` word boundaries; classify as failure, session or sudo | event | adapters/system\_authlog.py | 150 lookalike lines give 0 events |
| Software decoy | Flask app with in-process adapter | HTTP request | Route to action; username only; request.remote\_addr | Event plus a generic failure page | decoys/fake\_admin/ | Flask test client; asserts no password reaches disk |
| Data adapter | auditd parser | audit record | key filter; regexes with word boundaries for uid=, comm=, exe=, name= | event | adapters/data\_auditd.py | Records with other keys ignored; uid, auid and euid kept apart |
| Rules (Sec. V) | Wazuh XML | Decoded JSON | Base rule on field presence; child rules on decoy\_layer; escalation on severity critical | Alert with rule id, groups, mitre | deploy/wazuh/rules/ | Python evaluator plus wazuh-logtest |
| Consistency test | Cross-check | Rules XML plus knowledge base | Compare per-layer technique sets both ways | pass or fail | tests/consistency/ | Deliberately broken fixtures must fail |
| Algorithm 2 | handler.py plus AlertPipeline | AR stdin JSON | ParseAlert, Validate (drop on failure), Format, Log, try Notify | (event, msg, notified) | pipeline/ | Malformed input dropped; notifier raising gives notified=false |
| Eqs. 1-6 | Metrics functions | List of events, benign results, latencies | As in 5.2 | Dictionary of metrics | evaluation/metrics.py | Hand-computed cases; the paper's 26/66/79 mix gives 0.732 |
| Sec. VII-A | Harness | Corpora | Run every observation through the full chain; time each stage | Results JSON plus report | evaluation/harness.py | Pinned assertions as regression tests |

## 6. System architecture

The architecture keeps the paper's two tiers and its one interface: everything decoy-specific sits above DecoyAlertEvent and nothing decoy-specific sits below it. The only addition is the lab layout: the decoy host and a Wazuh server on separate VMs. That is my recommendation; the paper only says the Wazuh agent runs on the decoy host.

### 6.1 System architecture (deployment view)

```mermaid
flowchart LR
  subgraph ATK["Attacker VM (lab only)"]
    A["ssh / curl / scripted sessions"]
  end
  subgraph DH["Decoy host VM (Ubuntu)"]
    direction TB
    subgraph DT["Deception tier"]
      C["Cowrie SSH honeypot"] --> NA["Network adapter"]
      AL["auth.log"] --> SA["System adapter"]
      F["Flask fake admin + in-process adapter"]
      AU["auditd watch key"] --> DA["Data adapter"]
    end
    NA --> SCH[["DecoyAlertEvent + Emitter"]]
    SA --> SCH
    F --> SCH
    DA --> SCH
    SCH --> LOGS[("Per-decoy JSONL logs")]
    LOGS --> AG["Wazuh agent: logcollector"]
    AR["Active response: handler.py"] --> PL["AlertPipeline"]
    PL --> OL[("Orchestration log")]
    PL --> NT["Notifier: console / file"]
  end
  subgraph WS["Wazuh server VM"]
    M["Manager: JSON decoder + rules 100200-100210"] --> IDX[("Indexer")] --> DB["Dashboard"]
  end
  A --> C
  A --> F
  A -.->|"real sshd, see Q2"| AL
  AG --> M
  M -->|"AR command, rules_group"| AR
```

### 6.2 Component-level architecture

```mermaid
flowchart TB
  subgraph core["mirage_mesh.schema + kb (shared)"]
    V["vocab.py: closed vocabularies"]
    E["event.py: DecoyAlertEvent, validate"]
    K["kb/loader.py + knowledge_base.toml"]
  end
  subgraph ad["mirage_mesh.adapters (decoy-specific)"]
    B["base.py: normalize (Alg. 1)"]
    N1["network_cowrie.py"]
    N2["system_authlog.py"]
    N4["data_auditd.py"]
    T["tail.py: rotation-safe follower"]
  end
  FA["decoys/fake_admin/app.py"]
  EM["emitter.py"]
  subgraph pl["mirage_mesh.pipeline (shared)"]
    H["handler.py: AR entry"]
    P["pipeline.py: AlertPipeline (Alg. 2)"]
    FM["formatter.py"]
    NO["notifiers/: console, file"]
  end
  subgraph ev["mirage_mesh.evaluation"]
    RE["rule_eval.py"]
    HA["harness.py"]
    ME["metrics.py"]
    BE["bench.py"]
  end
  N1 --> B
  N2 --> B
  N4 --> B
  FA --> B
  T --> N1
  T --> N2
  T --> N4
  B --> K
  B --> E
  B --> EM
  E --> V
  H --> P
  P --> E
  P --> FM
  P --> NO
  HA --> B
  HA --> RE
  HA --> H
  HA --> ME
```

### 6.3 Data flow

```mermaid
flowchart LR
  R["Raw observation r"] --> P1{"Parse_d(r)"}
  P1 -->|"unparseable"| X1["discard"]
  P1 --> D{"p in domain(M_d)?"}
  D -->|"no"| X2["discard, no event"]
  D -->|"yes"| L["M_d(p): action, severity, stage, techniques"]
  L --> CX["ExtractContext_d: ip, port, user, details"]
  CX --> VA{"Validate(e)"}
  VA -->|"invalid"| ERR["SchemaValidationError"]
  VA -->|"valid"| W["Append JSON + fsync to log_d"]
  W --> WZ["Wazuh: decode JSON, rules"]
  WZ --> ARM["AR message (stdin JSON)"]
  ARM --> V2{"Validate again"}
  V2 -->|"fail"| DROP["Log drop (fail closed)"]
  V2 -->|"ok"| FMT["Format, identical for all layers"]
  FMT --> OLOG["Orchestration log"]
  FMT --> NOTI{"Notify"}
  NOTI -->|"exception"| NF["log exception, notified=false"]
  NOTI -->|"ok"| OK["notified=true"]
```

### 6.4 End-to-end execution workflow

```mermaid
sequenceDiagram
  participant At as Attacker
  participant Co as Cowrie
  participant Ad as Network adapter
  participant Em as Emitter
  participant Ag as Wazuh agent
  participant Ma as Wazuh manager
  participant Ha as handler.py
  participant Pi as AlertPipeline
  participant No as Notifier
  At->>Co: SSH login attempt (root / guess)
  Co->>Co: write cowrie.login.failed to cowrie.json
  Ad->>Co: tail cowrie.json
  Ad->>Ad: Alg. 1: ssh_login_failed, high, credential_access, T1110
  Ad->>Em: validated DecoyAlertEvent
  Em->>Em: append JSON line, fsync
  Ag->>Em: logcollector reads network log
  Ag->>Ma: forward event
  Ma->>Ma: rule 100200 then 100201 (network)
  Ma->>Ha: active response, alert JSON on stdin
  Ha->>Pi: ParseAlert, Validate
  Pi->>Pi: Format, Log
  Pi->>No: Notify
  No-->>Pi: ok
```

A critical event, such as `ssh_login_success`, also matches rule 100210. Only the agent-to-manager hops differ from the paper's harness, which replaced them with stand-ins.

### 6.5 How the components communicate

| From | To | Mechanism | Contract |
| --- | --- | --- | --- |
| Cowrie, auth.log, auditd | Adapters | File tailing (same host) | Native formats, read only |
| Flask decoy | Adapter | In-process function call | Request object goes to normalize() |
| Adapters | Wazuh agent | Per-decoy JSON-lines files | Listing 1 envelope, one event per line |
| Agent | Manager | Wazuh agent protocol (TCP 1514) | Built-in |
| Manager | handler.py | Active response, JSON on stdin | Wazuh AR message holding the full alert |
| Pipeline | Notifier | Python interface `notify(event, msg)` | May raise; the pipeline catches it |

### 6.6 Frontend, backend, database and API requirements

- **Frontend:** no custom UI is needed. The Wazuh dashboard provides the analyst view (Fig. 1). The Flask login page is a decoy, not a user interface. The reproduction report is a generated static file.
- **Backend:** a Python package containing the adapters, emitter, handler and pipeline, plus the tailers run as systemd services.
- **Database:** none in the paper. Storage is append-only JSONL files plus the Wazuh indexer, which ships with Wazuh. Adding a database would go against the paper's design without a reason.
- **APIs:** no REST API. The interfaces are internal Python interfaces, the Wazuh AR stdin contract and the decoy's HTTP routes (Section 11.6).
- **Infrastructure:** three lab VMs (decoy host, Wazuh server, attacker) on an isolated host-only network. The Wazuh server is resource-heavy; check the current Wazuh hardware requirements before sizing it.

## 7. Technology stack

The stack stays close to the paper: almost everything it needs is already named there, and the gaps are filled mostly from the Python standard library. Version numbers below are the paper's (Section VII-A); confirm they are available at Stage 1 rather than assume them.

### 7.1 Named in the paper

| Technology | Purpose | Why it fits | Alternatives | Advantages / limitations |
| --- | --- | --- | --- | --- |
| Ubuntu 26.04 LTS (kernel 6.6.87.2 in the paper) | Decoy host OS | The paper's test platform | Debian, RHEL | LTS support. Check that the Wazuh agent supports this release. That kernel version looks like a WSL2 kernel, which may explain the paper's note about a "non-native filesystem" |
| Cowrie, unmodified | Network decoy | Mature SSH/Telnet honeypot with native JSON logs | Kippo (abandoned), OpenCanary | Rich events. Can be fingerprinted (\[7\] to \[9\]); runs in its own virtual environment and user |
| auditd | Data-layer observation | Kernel file-read watches with keys | fanotify, eBPF tools | Standard and dependable. Multi-line records need correlating |
| Wazuh (agent, manager, indexer, dashboard) | Ingestion, rules, active response, UI | Auto-decodes JSON, supports ATT&CK tags in rules, has active response | Elastic + custom, Splunk | Free and complete. The server is heavy; active-response behaviour depends on the version |
| CPython 3.14.4 | Adapters, pipeline, harness | The paper's runtime | Go, Rust | Fast to develop in. Python start-up adds latency to every active-response call |
| Flask 3.1.3 | Software decoy | Minimal web framework | FastAPI, http.server | Simple. Run it behind a production WSGI server in the lab (see 7.2) |
| pytest 9.2.0 | Tests and pinned harness assertions | The paper's test tool | unittest | Fixtures and parametrisation |
| MITRE ATT&CK Enterprise v20.0 | Technique identifiers | Industry standard taxonomy | none | Changes over time, so pin the version |
| Unified Kill Chain \[17\] | Stage vocabulary | Source of the 7 stages | Lockheed kill chain | Finer-grained phases |

### 7.2 Needed but not specified in the paper

| Technology | Purpose | Why | Alternatives | Notes |
| --- | --- | --- | --- | --- |
| Standard library `dataclasses`, `re`, `json`, `os.fsync`, `tomllib`, `xml.etree` | Schema, parsers, emitter, knowledge base loading, rule evaluation | No extra dependencies | pydantic, PyYAML, jsonschema | Keeps the shared tier small, in line with the paper's 406-line claim |
| TOML file for the knowledge base | Human-reviewable mapping | Read by the standard library | YAML, JSON | A reviewer can read and comment on it (Section I) |
| JSON Schema file (documentation and tests only) | Machine-readable form of Table II | Contract for third parties | none | Optional `jsonschema` package as a test-only dependency |
| gunicorn | Serve the Flask decoy in the lab | Flask's development server is not for deployment | waitress, uWSGI | Bind the decoy port directly; no reverse proxy, so the peer address stays trustworthy |
| systemd | Run the tailers, decoy and Cowrie | Standard on Ubuntu | supervisord | Restart policies, sandboxing options |
| wazuh-logtest | Check the rules against real Wazuh | Proves our Python evaluator matches Wazuh | none | Runs on the manager |
| uv or pip + venv, pyproject.toml | Packaging | Reproducible installs | Poetry | Lock files |
| ruff, mypy | Lint and type checks | Cheap quality gate | flake8, pyright | Development only |
| VirtualBox/KVM with Vagrant or Multipass | Isolated lab VMs | Host-only network for safety | Docker (fine for Wazuh, not for auditd and real sshd) | auditd needs a real kernel, so use VMs, not containers, for the decoy host |
| OpenSSH client, curl, paramiko | Generate lab traffic | Scripted, repeatable sessions | none | No offensive tooling needed |

### 7.3 Optional improvements

| Technology | Purpose | Notes |
| --- | --- | --- |
| SMTP or webhook notifier | Practical alerting | Fits the existing notifier interface |
| GitHub Actions or another CI | Run tests on every commit | Harness runs with no services, so it suits CI |
| Official Wazuh Docker single-node deployment | Faster setup of the Wazuh server | The decoy host stays a VM |

## 9. Dataset and data requirements

No public dataset is needed, and none has been obtained. The authors' corpora are "available on request" (Section VII-C), so the plan generates equivalent corpora from native-format samples. If the authors share theirs, we run both.

| Data | Source | Format | Preprocessing | Storage | Availability |
| --- | --- | --- | --- | --- | --- |
| Native Cowrie samples | Captured from our own lab Cowrie, plus Cowrie's documentation | JSON lines (eventid, src\_ip, src\_port, username, input, session, timestamp) | Replace addresses with RFC 5737 documentation addresses | corpora/samples/cowrie/ | Must be captured in Stage 2 |
| Native auth.log samples | Lab decoy host (sshd, su, sudo, pam\_unix, CRON) | Syslog text | Fix hostnames and timestamps | corpora/samples/authlog/ | Must be captured |
| Native auditd samples | Lab host with the watch rule active | Key=value records (SYSCALL, PATH, CWD, PROCTITLE), several lines per event | Group lines by serial number | corpora/samples/auditd/ | Must be captured |
| HTTP requests | Generated with the Flask test client | Method, path, form, peer address | none | Generated in code | Generated |
| Attack corpus | Generator script | JSONL of native observations tagged with the expected (layer, action, severity, stage, techniques) | Seeded random variation of address, account, command and payload | corpora/attack/ | To build: 12 sessions; target 171 observations with 65/65/27/14 per layer and a 26/66/79 severity mix, so the run is directly comparable |
| Benign corpus | Generator script | Same envelope, expected = no event | Categories from Sec. VII-A | corpora/benign/ | To build: 1,050 observations including 150 lookalike-account lines. The split of the other categories is not published, so we choose and document it (Q6) |
| Knowledge base | Curated | TOML | Checked by tests | src/mirage\_mesh/kb/ | Written (Section 5.1) |
| ATT&CK reference | MITRE | Technique IDs | Pin v20.0 | Documentation only | Public |
| Honeytoken content | Generator | INI-style credential file with obviously fake, invalid keys | none | Decoy host only, never committed if realistic | Generated |

**Input parameters to keep in configuration:** decoy account name (default `backup-admin`), honeytoken path (default `/opt/backup/.aws/credentials`, from Fig. 2), audit watch key, Cowrie log path, Flask bind address and port, log directory, τ (1 s), DEM weights (0.2 each), random seed.

**Benign categories (Sec. VII-A):** key-based logins by real users; administrative sudo commands by real users; failed logins for other users; cron sessions; audit records under other watch keys; HTTP requests to non-decoy paths; lookalike names such as `backup-administrator` and `admin-backup`. I suggest adding three categories the paper does not test: Wazuh's own file-integrity reads, backup or antivirus software reading the honeytoken, and configuration-management sweeps. These are the false-positive sources the paper itself names in Section III-A.

**Data storage:** append-only JSONL per decoy plus the orchestration log, with logrotate configured. Results from each harness run go to `results/<timestamp>/` with the environment details recorded. Nothing is stored about real users beyond what the host logs already hold.

## 10. Development roadmap

The research contribution (Stages 2 and 3) and its harness-based validation come before the live lab. Stages 6 and 7 can run on the harness as soon as Stage 3 is done, and are repeated on the live lab after Stage 4. Durations are my estimates for one developer.

```mermaid
flowchart LR
  S1["1. Setup ~2-3 d"] --> S2["2. Core schema, KB, emitter ~4-5 d"]
  S2 --> S3["3. Adapters, rules, pipeline ~6-8 d"]
  S3 --> S5["5. Testing (continuous, hardening ~3 d)"]
  S3 --> S6a["6/7 on harness ~4-5 d"]
  S3 --> S4["4. Live lab integration ~6-8 d"]
  S4 --> S6b["6/7 on live lab ~3 d"]
  S6a --> S8["8. Docs and deployment ~3-4 d"]
  S6b --> S8
  S5 --> S8
```

### Stage 1: Environment and repository setup

- **Tasks:** create the repository and pyproject; set up the venv, ruff, mypy and pytest; set up CI; write a lab design note; confirm versions of Ubuntu, Python, Flask, Wazuh and Cowrie; settle open questions Q1, Q2 and Q5.
- **Technical requirements:** Python 3.14 (or the nearest available version, recorded), git, a machine able to run 3 VMs.
- **Expected output:** skeleton repository (Section 11.1) with a passing empty test suite and CI.
- **Dependencies:** none.
- **Completion criteria:** `pytest` and lint pass in CI; versions recorded in `docs/environment.md`.
- **Challenges:** the exact versions the paper used may not all be installable; record any substitutions.

### Stage 2: Core architecture and foundational modules

- **Tasks:** vocabularies; DecoyAlertEvent and its validator; knowledge base TOML and loader; emitter; generic normalize(); JSON Schema file.
- **Technical requirements:** standard library only.
- **Expected output:** schema, kb and emitter packages with unit tests (tasks T02 to T05).
- **Dependencies:** Stage 1; answers to Q1 (action list) and Q5 (envelope).
- **Completion criteria:** golden test against Listing 1 passes; knowledge base totality test passes with 7 stages and 8 techniques; fsync durability test passes.
- **Challenges:** freezing the action vocabulary before the authors confirm it. Mitigation: keep it in one file so changing it is cheap.

### Stage 3: Implementation of the research methodology

- **Tasks:** the four adapters; the Flask decoy; the Wazuh rule XML; the Python rule evaluator; the consistency test; handler, pipeline, formatter and notifiers; native sample fixtures (T06 to T11).
- **Technical requirements:** native samples captured from a scratch VM (Cowrie, auditd, auth.log).
- **Expected output:** the complete processing chain running as a library.
- **Dependencies:** Stage 2.
- **Completion criteria:** every adapter has fixtures for each action and negative fixtures; the consistency test passes and also fails on a deliberately broken fixture; the handler drops malformed input; a notifier exception gives notified=false.
- **Challenges:** multi-line auditd records; differences between auth.log formats; making the Python evaluator behave exactly like Wazuh.

### Stage 4: Backend and frontend integration (live lab)

- **Tasks:** build the VMs; install Cowrie (moving real sshd off port 22, per Q2), auditd rule, decoy account, Flask decoy under gunicorn, Wazuh agent and server; add the localfile, rules and active-response configuration; tailer services; dashboard saved search (T14).
- **Technical requirements:** an isolated host-only network with no route to the internet or the LAN.
- **Expected output:** a working lab where scripted attacks appear on the Wazuh dashboard and reach the notifier.
- **Dependencies:** Stage 3; Q2 settled.
- **Completion criteria:** one scripted session per layer is seen end to end; wazuh-logtest agrees with the Python evaluator on every corpus event.
- **Challenges:** Wazuh resource needs; the active-response executable format and permissions; how the decoy account behaves safely.

### Stage 5: Testing and debugging

- **Tasks:** fill unit-test gaps; property tests for the schema; fuzz the handler with malformed AR messages; test log rotation; security tests (no password written to disk, spoofed X-Forwarded-For ignored).
- **Expected output:** a test count at or above the paper's 109, with no flaky tests.
- **Dependencies:** Stages 3 and 4.
- **Completion criteria:** all tests green three runs in a row; coverage of 90% or more on the shared tier.
- **Challenges:** timing-sensitive tailer tests.

### Stage 6: Performance evaluation

- **Tasks:** per-stage latency (mean and p95) for n=171; throughput over runs of 2,000 / 2,000 / 10,000; repeat on a native filesystem and on a non-native one; live end-to-end latency in the lab (new).
- **Expected output:** Table VII and throughput figures from our runs, with full hardware details.
- **Dependencies:** Stage 3 (harness), Stage 4 (live).
- **Completion criteria:** results reproducible within ±20% across three runs on the same machine.
- **Challenges:** fsync cost depends on the storage stack (Section VII-B), so absolute numbers will not carry over between machines.

### Stage 7: Research validation and comparison

- **Tasks:** run experiments E1 to E8 (Section 12); baseline comparisons; generate the reproduction report.
- **Expected output:** a report placing our values beside Tables V to VII, with every difference explained.
- **Dependencies:** Stages 5 and 6.
- **Completion criteria:** the success criteria in Section 12.4 are met, or each miss is explained.
- **Challenges:** separating reproduction from the extensions we add.

### Stage 8: Documentation and final deployment

- **Tasks:** README, architecture document, lab setup guide, operations runbook (rotating the honeytoken, adding a decoy), guide to the knowledge base, reproduction instructions, release tag.
- **Expected output:** documentation that lets a new person rebuild the lab and repeat every figure.
- **Dependencies:** all previous stages.
- **Completion criteria:** a dry run by someone else succeeds using only the documentation.
- **Challenges:** keeping the documentation in step with the configuration. Mitigation: generate tables from the knowledge base file.

## 11. Module-wise implementation plan (Claude Code preparation)

The codebase splits along the paper's own line: a small shared tier (`schema`, `kb`, `emitter`, `pipeline`) and thin per-decoy adapters. Claude Code can build it in 15 self-contained tasks (11.10), each ending with green tests.

### 11.1 Directory structure

```text
mirage-mesh/
├── pyproject.toml            # package, deps, ruff/mypy/pytest config
├── README.md
├── config/mirage_mesh.example.toml
├── src/mirage_mesh/
│   ├── schema/   vocab.py  event.py  errors.py  decoy_alert_event.schema.json
│   ├── kb/       knowledge_base.toml  loader.py
│   ├── emitter.py
│   ├── config.py
│   ├── adapters/ base.py  network_cowrie.py  system_authlog.py  data_auditd.py  tail.py  run.py
│   ├── decoys/fake_admin/  app.py  templates/login.html
│   ├── pipeline/ handler.py  pipeline.py  formatter.py  notifiers/{base,console,file}.py
│   └── evaluation/ rule_eval.py  harness.py  metrics.py  bench.py  report.py
├── deploy/
│   ├── wazuh/  rules/mirage_mesh_rules.xml  ossec_agent_snippet.xml  ossec_manager_snippet.xml  ar/mirage_mesh_handler
│   ├── cowrie/ cowrie.cfg.local  userdb.txt
│   ├── auditd/ mirage_mesh.rules
│   ├── systemd/ mirage-mesh-tail@.service  mirage-mesh-fake-admin.service
│   ├── honeytoken/ generate.py
│   └── lab/ Vagrantfile  provision_*.sh
├── corpora/  samples/{cowrie,authlog,auditd}/  generate_attack.py  generate_benign.py  attack/  benign/
├── tests/    unit/  adapters/  consistency/  pipeline/  integration/  evaluation/  security/
├── scripts/  run_eval.py  run_bench.py  lab_attack.py
├── results/  (gitignored, one folder per run)
└── docs/     architecture.md  lab_setup.md  operations.md  knowledge_base.md  reproduction.md  environment.md
```

### 11.2 File-level responsibilities

| File | Responsibility | Tier |
| --- | --- | --- |
| schema/vocab.py | Closed vocabularies: layers, types, severities, 7 stages, technique regex, layer-to-type pairing | Shared |
| schema/event.py | Frozen DecoyAlertEvent; `validate()`; `to_envelope()` and `from_envelope()` | Shared |
| schema/errors.py | SchemaValidationError, KnowledgeBaseError | Shared |
| kb/knowledge\_base.toml | M\_d for every decoy (Section 5.1) | Shared data |
| kb/loader.py | Load and check the knowledge base; `lookup(decoy_type, action)` | Shared |
| emitter.py | Append and fsync per-decoy logs, one writer lock per file | Shared |
| config.py | Load and check settings | Shared |
| adapters/base.py | Adapter interface (parse\_native, extract\_context) and `normalize()` implementing Alg. 1 | Shared |
| adapters/network\_cowrie.py | Parse Cowrie JSON; eventid to action | Decoy |
| adapters/system\_authlog.py | Parse auth.log with word-boundary account matching | Decoy |
| adapters/data\_auditd.py | Group audit records by serial; key filter; uid kept apart from auid and euid | Decoy |
| adapters/tail.py, run.py | Rotation-safe follower with saved offset; command-line entry per adapter | Shared |
| decoys/fake\_admin/app.py | Flask routes GET and POST /admin; calls normalize() in process | Decoy |
| pipeline/handler.py | Active-response entry: read stdin, call pipeline, exit 0 | Shared |
| pipeline/pipeline.py | AlertPipeline (Alg. 2) | Shared |
| pipeline/formatter.py | One message format for all layers | Shared |
| pipeline/notifiers/\*.py | Notifier interface; console and file backends | Shared |
| evaluation/rule\_eval.py | Evaluate our rule XML (if\_sid, field regex, mitre, groups) | Evaluation |
| evaluation/harness.py | Full-chain run over the corpora with stage timings | Evaluation |
| evaluation/metrics.py | Eqs. 1 to 6 | Evaluation |
| evaluation/bench.py, report.py | Throughput runs; comparison report | Evaluation |
| deploy/wazuh/ar/mirage\_mesh\_handler | Executable wrapper that calls handler.py with the project venv's Python | Deploy |

### 11.3 Dependency list

| Group | Packages |
| --- | --- |
| Runtime, core | Python standard library only |
| Runtime, software decoy | Flask 3.1.x, gunicorn |
| Development and test | pytest 9.x, hypothesis, ruff, mypy, jsonschema (test-only) |
| Lab traffic | paramiko (optional; the OpenSSH client also works) |
| System (decoy host) | auditd, Cowrie in its own virtual environment, Wazuh agent, OpenSSH server |
| System (server) | Wazuh manager, indexer and dashboard |

### 11.4 Environment configuration

`config/mirage_mesh.toml` (example values):

```toml
[paths]
log_dir = "/var/log/mirage-mesh"          # one network/system/software/data .jsonl each
orchestration_log = "/var/log/mirage-mesh/orchestration.log"

[network]
decoy_id = "network-ssh-cowrie-01"
cowrie_log = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"

[system]
decoy_id = "system-account-01"
account = "backup-admin"
auth_log = "/var/log/auth.log"

[software]
decoy_id = "software-fakeadmin-01"
bind = "0.0.0.0:8080"
path = "/admin"

[data]
decoy_id = "data-honeytoken-01"
watch_key = "mirage_honeytoken"
honeytoken_path = "/opt/backup/.aws/credentials"
audit_log = "/var/log/audit/audit.log"

[notify]
backends = ["console", "file"]

[evaluation]
tau_seconds = 1.0
weights = [0.2, 0.2, 0.2, 0.2, 0.2]
seed = 20261213
```

The decoy IDs other than `network-ssh-cowrie-01` (which appears in Listing 1) were chosen by us.

### 11.5 Database schema

No database is used (Section 6.6). The schema we persist is the event itself, held as JSON Schema in `decoy_alert_event.schema.json`:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "DecoyAlertEvent",
  "type": "object",
  "required": ["decoy_id", "decoy_layer", "decoy_type", "event_action", "severity"],
  "additionalProperties": false,
  "properties": {
    "decoy_id": {"type": "string", "minLength": 1},
    "decoy_layer": {"enum": ["network", "system", "software", "data"]},
    "decoy_type": {"enum": ["fake_ssh", "decoy_account", "fake_login", "honeytoken_file"]},
    "event_action": {"type": "string"},
    "severity": {"enum": ["low", "medium", "high", "critical"]},
    "kill_chain_stage": {"enum": ["reconnaissance", "delivery", "exploitation", "credential_access", "discovery", "privilege_escalation", "collection"]},
    "mitre_techniques": {"type": "array", "items": {"type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$"}},
    "source_ip": {"type": "string"},
    "source_port": {"type": "integer", "minimum": 0, "maximum": 65535},
    "username": {"type": "string"},
    "details": {"type": "object"},
    "timestamp": {"type": "string", "format": "date-time"},
    "schema_version": {"const": "1.0"}
  }
}
```

The JSON Schema alone cannot express the per-decoy closed action set (`event_action`) or the layer-to-type pairing. Both are enforced in `event.py` against the knowledge base. Accepting sub-technique IDs (T####.###) goes slightly beyond Table II's "T####" and is noted as open question Q7.

### 11.6 Interface and API specification

**Python interfaces**

- `normalize(adapter, raw) -> DecoyAlertEvent | None`. Raises SchemaValidationError.
- `Adapter.parse_native(raw) -> Parsed | None`; `Adapter.action_of(parsed) -> str | None`; `Adapter.extract_context(parsed) -> Context`.
- `Emitter.append(event) -> None`. Writes, flushes and fsyncs.
- `AlertPipeline.handle(message: str) -> Result(event | None, msg | None, notified: bool)`.
- `Notifier.notify(event, msg) -> None`. May raise.

**Software decoy HTTP routes**

| Method and path | Response | Event |
| --- | --- | --- |
| GET /admin | 200, login form | admin\_page\_view (medium) |
| POST /admin, form fields username and password | 401, generic "Invalid credentials" page | login\_attempt (high); username kept, password thrown away before logging |
| Any other path | 404 | none (benign corpus checks this) |

**Wazuh active-response input (stdin).** In current Wazuh 4.x versions the message is a JSON object of the form `{"version":1,"origin":{...},"command":"add","parameters":{"alert":{...,"rule":{...},"data":{"mirage_mesh":{...}}},...}}`. The handler reads `parameters.alert.data.mirage_mesh`. Confirm the exact shape against the installed version in Stage 4.

**Wazuh configuration sketch**

```xml
<!-- deploy/wazuh/rules/mirage_mesh_rules.xml (manager) -->
<group name="mirage_mesh,">
  <rule id="100200" level="8">
    <decoded_as>json</decoded_as>
    <field name="mirage_mesh.decoy_layer">\.+</field>
    <description>Mirage Mesh decoy interaction: $(mirage_mesh.decoy_layer) $(mirage_mesh.event_action)</description>
  </rule>
  <rule id="100201" level="10">
    <if_sid>100200</if_sid>
    <field name="mirage_mesh.decoy_layer">^network$</field>
    <description>Mirage Mesh network layer: $(mirage_mesh.event_action)</description>
    <mitre><id>T1046</id><id>T1059</id><id>T1078</id><id>T1105</id><id>T1110</id></mitre>
    <group>mirage_mesh_network,</group>
  </rule>
  <!-- 100202 system (T1078,T1110,T1548), 100203 software (T1110,T1595), 100204 data (T1552) -->
  <rule id="100210" level="13">
    <if_sid>100201,100202,100203,100204</if_sid>
    <field name="mirage_mesh.severity">^critical$</field>
    <description>Mirage Mesh CRITICAL: $(mirage_mesh.decoy_layer) $(mirage_mesh.event_action)</description>
  </rule>
</group>

<!-- agent ossec.conf: one localfile per decoy log -->
<localfile><log_format>json</log_format><location>/var/log/mirage-mesh/network.jsonl</location></localfile>

<!-- manager ossec.conf -->
<command><name>mirage-mesh-handler</name><executable>mirage_mesh_handler</executable><timeout_allowed>no</timeout_allowed></command>
<active-response><command>mirage-mesh-handler</command><location>local</location><rules_group>mirage_mesh</rules_group></active-response>
```

Rule levels were set by the authors (Q10); the paper does not list them. Live Wazuh issues one alert per event, from the deepest rule that matches. So a critical event's alert carries rule 100210, and may not carry the per-layer ATT&CK tags unless the rules repeat them (risk R7, question Q8). The paper's harness evaluated each rule separately, so it would not have hit this.

### 11.7 Testing strategy

| Level | What | Examples |
| --- | --- | --- |
| Unit | Schema, knowledge base, emitter, metrics, formatter | Each vocabulary rejects outside values; port bounds; DEM bounds; weights must sum to 1 |
| Adapter | One fixture per action, plus negatives | Cowrie unknown eventid discarded; `backup-administrator` gives 0 events; auid=1000 uid=0 parsed correctly |
| Consistency | Knowledge base against rules | Technique missing from a rule makes the test fail; extra technique in a rule makes it fail |
| Pipeline | Alg. 2 properties | Malformed JSON dropped and logged; valid event notified; notifier raises gives notified=false and the pipeline keeps going |
| Property and fuzz | hypothesis | Random dicts never crash the validator; random bytes never crash the handler |
| Integration | Full chain in process | Corpus observation through to notifier output matches the expected tuple |
| Evaluation (pinned) | Harness assertions | 171/171 matched, 0/1,050 false positives, coverage 4/4 and 7/7 |
| Live end-to-end | Lab VMs | Scripted session per layer appears on the dashboard and the notifier |
| Security | Decoy hygiene | No password in any log; X-Forwarded-For ignored; handler never runs shell commands built from input |

### 11.8 Security considerations

- **Isolation:** the lab runs on a host-only network with no route out. Cowrie runs as an unprivileged `cowrie` user. The decoy host is treated as disposable and rebuilt from snapshot after each live test.
- **Decoy account:** it must not become a real way in. Open question Q2 decides between options: a locked account so only failures are observed; a login that drops into a jail or container; or a sacrificial VM. Never give it sudo rights.
- **Honeytoken:** credentials must be fake and must not work against any real service. Rotate them after any read (Section III-A).
- **Fake admin page:** never store passwords; use the socket peer address; escape any echoed input; limit request size; no backend calls.
- **Response path:** fails closed; no shell or eval on alert content; the handler runs with least privilege, as a non-root user if Wazuh allows.
- **Log integrity:** log directory owned by a dedicated user, mode 0750; logrotate. An attacker with root can still erase evidence; this is the trusted-computing-base limit stated in Section III-A.
- **Secrets:** no real credentials in the repository; the Wazuh enrolment key comes from the environment.

### 11.9 Deployment requirements

- Decoy host VM: Ubuntu (26.04 or nearest supported), at least 2 vCPU and 2 GB RAM (my estimate); auditd; Cowrie on port 22 via an iptables redirect, with real sshd moved to a management port reachable only from the admin network (pending Q2); Flask decoy under gunicorn; Wazuh agent; systemd units for the three tailers.
- Wazuh server VM: sized to Wazuh's published requirements for an all-in-one install.
- Attacker VM: OpenSSH client, curl, Python with paramiko.
- Provisioning scripts are idempotent; `make lab-up` and `make lab-down`; a snapshot before each experiment.

### 11.10 Claude Code task sequence

Run the tasks in order. Each one is self-contained, gets its own commit, and is finished only when its tests pass and lint is clean. Do not start T06 until Q1 (the action list) is answered; T14 and T15 also need Q2.

**T01: Repository scaffold**

- **Objective:** a working skeleton and toolchain.
- **Research reference:** Sec. VII-A environment (Python 3.14, pytest, Flask).
- **Files:** pyproject.toml, README.md, the src/tests/docs tree from 11.1, CI config, docs/environment.md.
- **Requirements:** src layout; ruff, mypy (strict on shared tier), pytest config; Python version recorded.
- **Expected behaviour:** `pytest` runs and collects zero tests without error.
- **Test cases:** CI runs lint, type checks and tests.
- **Acceptance:** CI passes; tree matches 11.1.

**T02: Vocabularies and DecoyAlertEvent**

- **Objective:** implement Table II.
- **Research reference:** Table II, Listing 1, Fig. 1 ("13 fields").
- **Files:** schema/vocab.py, schema/event.py, schema/errors.py, schema/decoy\_alert\_event.schema.json, tests/unit/test\_event.py.
- **Requirements:** frozen dataclass; 5 required fields; closed vocabularies; port 0-65535; technique regex; timestamp auto-filled as ISO-8601 UTC with "Z"; schema\_version "1.0"; envelope round trip.
- **Expected behaviour:** valid input gives an event; anything invalid raises SchemaValidationError naming the field.
- **Test cases:** Listing 1 parses and re-serialises with the same fields; each vocabulary rejects an outside value; port -1 and 65536 rejected; missing timestamp filled; JSON Schema and Python validator agree on 200 generated samples.
- **Acceptance:** all pass; module under about 150 lines.

**T03: Knowledge base and loader**

- **Objective:** M\_d as an auditable file.
- **Research reference:** Sec. IV, Tables III and IV, Section 5.1 of this plan.
- **Files:** kb/knowledge\_base.toml, kb/loader.py, tests/unit/test\_kb.py.
- **Requirements:** per decoy type: action to severity, stage, techniques; loader checks vocabularies and that severity follows Table III's action classes.
- **Expected behaviour:** `lookup("fake_ssh","ssh_login_failed")` returns (high, credential\_access, \[T1110\]); unknown actions return None.
- **Test cases:** union of stages is exactly the 7; union of techniques is exactly the 8; every severity is medium, high or critical; a malformed file raises KnowledgeBaseError.
- **Acceptance:** all pass; docs/knowledge\_base.md generated from the file.

**T04: Emitter**

- **Objective:** durable append (Alg. 1 step 7).
- **Research reference:** Alg. 1; Sec. VII-B on fsync.
- **Files:** emitter.py, tests/unit/test\_emitter.py.
- **Requirements:** compact JSON, one line per event; open in append mode; flush and os.fsync; a lock per file; creates the directory with mode 0750.
- **Expected behaviour:** each call adds exactly one parseable line.
- **Test cases:** 1,000 appends from 4 threads give 1,000 valid lines; a subprocess killed right after append leaves the line on disk; fsync is called (spy).
- **Acceptance:** all pass.

**T05: Generic normalize() (Algorithm 1)**

- **Objective:** one normalisation path for every adapter.
- **Research reference:** Alg. 1 steps 1 to 8.
- **Files:** adapters/base.py, tests/unit/test\_normalize.py.
- **Requirements:** abstract Adapter with parse\_native, action\_of, extract\_context; normalize() follows the steps in order and returns the event.
- **Expected behaviour:** out-of-domain input returns None and writes nothing; an invalid event raises before anything is written.
- **Test cases:** fake adapter covering each branch; emitter not called on discard or on validation error.
- **Acceptance:** all pass; normalize() has no branches on layer or type.

**T06: Network adapter (Cowrie)**

- **Objective:** network layer.
- **Research reference:** Table IV row 1; Listing 1; Fig. 2 steps 4-5.
- **Files:** adapters/network\_cowrie.py, corpora/samples/cowrie/\*.json, tests/adapters/test\_network.py.
- **Requirements:** map Cowrie eventids per the knowledge base; context from src\_ip, src\_port, username, session, input or url; never write to Cowrie files.
- **Expected behaviour:** the Listing 1 input line gives the Listing 1 event (apart from timestamp).
- **Test cases:** one fixture per action; unknown eventid gives None; malformed JSON gives None and no exception.
- **Acceptance:** all pass; under about 100 lines (paper's adapter average is 89).

**T07: System adapter (auth.log)**

- **Objective:** decoy-account layer.
- **Research reference:** Table IV row 2; Sec. V whole-word match; Sec. VII-A lookalikes; Fig. 2 steps 6-7.
- **Files:** adapters/system\_authlog.py, corpora/samples/authlog/\*, tests/adapters/test\_system.py.
- **Requirements:** regexes for failed password, session opened and sudo; the account matched with \\b boundaries, escaped and taken from config.
- **Expected behaviour:** only lines about the decoy account produce events.
- **Test cases:** backup-administrator, admin-backup and xbackup-admin give 0 events; sudo by a real admin gives 0; each action fixture maps correctly.
- **Acceptance:** all pass.

**T08: Software decoy (Flask fake admin)**

- **Objective:** software layer.
- **Research reference:** Table IV row 3; Sec. V privacy and address rules; Fig. 2 steps 8-9.
- **Files:** decoys/fake\_admin/app.py, templates/login.html, tests/adapters/test\_software.py, tests/security/test\_fake\_admin.py.
- **Requirements:** routes as in 11.6; in-process normalize(); username only; request.remote\_addr only; size limit; generic failure page.
- **Expected behaviour:** GET gives medium admin\_page\_view; POST gives high login\_attempt and a 401.
- **Test cases:** password value never appears in any log file; X-Forwarded-For header ignored; /other gives 404 and no event.
- **Acceptance:** all pass.

**T09: Data adapter (auditd)**

- **Objective:** honeytoken layer.
- **Research reference:** Table IV row 4; Sec. V uid parsing; Fig. 2 step 10.
- **Files:** adapters/data\_auditd.py, corpora/samples/auditd/\*, tests/adapters/test\_data.py.
- **Requirements:** group records by audit serial; filter on key; regex `(?<![a-z])uid=` and the like, so uid, auid and euid stay separate; context holds uid, auid, comm, exe and path.
- **Expected behaviour:** a read of the watched file gives a critical file\_read event.
- **Test cases:** other keys ignored; `auid=1000 uid=0 euid=0` gives uid 0 and auid 1000; partial or interleaved records handled.
- **Acceptance:** all pass.

**T10: Wazuh rules, Python evaluator, consistency test**

- **Objective:** one ruleset, checked mechanically.
- **Research reference:** Sec. V; Fig. 1 rule IDs; Table VI rule 100210.
- **Files:** deploy/wazuh/rules/mirage\_mesh\_rules.xml, evaluation/rule\_eval.py, tests/consistency/test\_kb\_rules.py.
- **Requirements:** rules as in 11.6; evaluator supports decoded\_as json, field regex, if\_sid and mitre; consistency test compares per-layer technique sets both ways.
- **Expected behaviour:** each event matches 100200 and its layer rule; critical events also match 100210.
- **Test cases:** one event per action; mutated XML (a technique removed or added) makes the consistency test fail.
- **Acceptance:** all pass; behaviour difference from live Wazuh written up (Q8).

**T11: Handler, AlertPipeline, formatter, notifiers (Algorithm 2)**

- **Objective:** decoy-agnostic response.
- **Research reference:** Alg. 2; Sec. IV fail-closed properties.
- **Files:** pipeline/*.py, deploy/wazuh/ar/mirage\_mesh\_handler, tests/pipeline/*.
- **Requirements:** parse the AR JSON; rebuild and validate the event; one format; log; try notify; return (event, msg, notified); always exit 0.
- **Expected behaviour:** malformed input is logged as a drop and goes no further; notifier failure gives notified=false.
- **Test cases:** round trip for one event per action keeps layer, action and techniques; fuzzed stdin never crashes; no `if layer` anywhere in pipeline/ (checked by AST).
- **Acceptance:** all pass.

**T12: Corpus generators**

- **Objective:** rebuild both corpora.
- **Research reference:** Sec. VII-A; Section 9 of this plan.
- **Files:** corpora/generate\_attack.py, generate\_benign.py, corpora/attack/, corpora/benign/, tests/evaluation/test\_corpora.py.
- **Requirements:** seeded; 12 attack sessions; target 171 observations (65/65/27/14) and severities 26/66/79; 1,050 benign observations including 150 lookalikes; each line carries its expected outcome.
- **Expected behaviour:** the same seed gives identical files.
- **Test cases:** counts, coverage of every action, stage and technique; addresses only from RFC 5737 ranges.
- **Acceptance:** all pass; category split documented.

**T13: Harness, metrics, benchmarks, report**

- **Objective:** repeat Sec. VII and Tables V to VII.
- **Research reference:** Eqs. 1-6; Sec. VII; Tables V-VII.
- **Files:** evaluation/harness.py, metrics.py, bench.py, report.py, scripts/run\_eval.py, run\_bench.py, tests/evaluation/\*.
- **Requirements:** production code at every stage; perf\_counter\_ns timings per stage; throughput runs of 2,000 / 2,000 / 10,000; results JSON plus Markdown report with environment details.
- **Expected behaviour:** one command produces the full report.
- **Test cases:** metrics checked against hand-computed values (26/66/79 gives ID 0.7316); pinned assertions: 171/171, 0/1,050, 4/4, 7/7, 8 techniques.
- **Acceptance:** report generated; pinned tests pass.

**T14: Deployment configuration and lab provisioning**

- **Objective:** a repeatable live lab.
- **Research reference:** Sec. V; Fig. 1.
- **Files:** deploy/\*\* (cowrie, auditd, wazuh snippets, systemd, honeytoken/generate.py, lab/).
- **Requirements:** idempotent scripts; host-only network; account design per Q2; tailers as services.
- **Expected behaviour:** `make lab-up` gives a running lab.
- **Test cases:** provisioning smoke test; wazuh-logtest run over every corpus event agrees with the Python evaluator.
- **Acceptance:** one scripted session per layer is visible on the dashboard and the notifier.

**T15: Live validation and documentation**

- **Objective:** live measurements and final docs.
- **Research reference:** Sec. VIII (live deployment as next step).
- **Files:** scripts/lab\_attack.py, docs/\*.md, results/.
- **Requirements:** replay the 12 attack sessions live; measure end-to-end latency from injection to notifier; repeat the benign activity live.
- **Expected behaviour:** live results reported separately from harness results.
- **Test cases:** every live attack event alerted; no benign events.
- **Acceptance:** reproduction report complete; a dry run of the docs by another person succeeds.

## 12. Research validation strategy

We count a claim as reproduced only after our own experiments have run and met the criteria in 12.4. Until then, every figure in this plan is the paper's, not ours. No experiment has been run yet.

### 12.1 How the original results were obtained

- A full-chain harness ran production code at every stage. Only Wazuh's daemons were replaced, and Cowrie, auditd and the Wazuh agent were represented by captured native samples (Sec. VII-A).
- Two corpora: 171 attack observations from 12 scripted attack sessions, and 1,050 benign observations.
- Platform: Ubuntu 26.04, kernel 6.6.87.2, CPython 3.14.4, pytest 9.2.0, Flask 3.1.3. Measurements were sequential, single-process and unbatched.
- The paper's assertions are pinned as 109 tests.

### 12.2 Metrics

LC, KC, ID, NL (τ = 1 s), FPR, DEM (equal weights); rule-match rate; escalation rate; round-trip fidelity; notification delivery; per-stage mean and p95 latency; throughput; shared-tier and per-adapter source lines; test count.

### 12.3 Experiments

| ID | Experiment | Paper value | What it really tests |
| --- | --- | --- | --- |
| E1 | Attack corpus through the full chain: base and per-layer rule matches | 171/171 | Code: adapters plus rules |
| E2 | Critical-event escalation (rule 100210) | 79/79 | Code: rules |
| E3 | Active-response round-trip fidelity and notification | 171/171, 171/171 | Code: handler plus pipeline |
| E4 | Benign corpus false positives, including 150 lookalikes | 0/1,050 (≤ 0.29%) | Code: adapter scoping |
| E5 | Coverage: layers, stages, techniques | 4/4, 7/7, 8 | Mostly corpus design |
| E6 | ID and DEM | 0.732, 0.946 | Mostly corpus design and weights |
| E7 | Per-stage latency, n=171 | 0.88 ms mean, 1.66 ms p95 | Code plus hardware |
| E8 | Throughput over 2,000 / 2,000 / 10,000 events | 2,610 to 2,693 events/s | Code plus storage |
| E9 (new) | Live lab end-to-end latency and detection | not reported | Real Wazuh path |
| E10 (new) | Source-line counts: shared tier vs adapters, and a real per-decoy baseline | 406 / 89, estimated 1,600 | Claim of lower maintenance cost |

### 12.4 Success criteria

- **E1 to E4:** exact match (100% matching and fidelity, 0 false positives). Anything less is a failure to reproduce and must be investigated.
- **E5 and E6:** match within rounding when we use the paper's corpus configuration. Report them, but count them as corpus properties, not system performance (Sec. VII-B makes the same point).
- **E7 and E8:** same order of magnitude on comparable hardware with a native filesystem. Report hardware details and do not expect equal numbers, since the paper itself says these depend on the host.
- **Consistency test:** passes on the real files and fails on mutated ones.
- **Test count:** at least 109 is a target, not a validity criterion.

### 12.5 Baselines to compare

The paper implemented no baseline. Its 1,600-line alternative is an estimate. We propose:

1. **Naive substring matcher** for the decoy account and the audit key. Expected: false positives on the 150 lookalike lines. This shows why word-boundary matching matters.
2. **Per-decoy pipeline**, a minimal separate detect-and-respond path for each decoy, to measure source lines against the shared tier (E10).
3. **Harness against live** latency (E7 against E9), to show how much latency Wazuh adds.

### 12.6 Three kinds of work, kept separate

| Category | Includes | Labelled in the report as |
| --- | --- | --- |
| Reproducing the research | E1 to E8 using the paper's design, corpora rebuilt to its description | "Reproduction" |
| Improving the method | Fix for critical alerts losing layer tags (Q8), extra benign categories, safer decoy-account design, sub-technique support | "Extension", with the reason and the effect on results |
| Product features | Live lab, email or webhook notifier, CI, report generator | "Engineering", not compared with the paper |

## 13. Risk and gap analysis

Two risks are rated high and both have workable fixes: the decoy-account design (R1) and the gap between the paper's harness and a live deployment (R2). Nothing here makes the project infeasible.

| ID | Risk | Category | Severity | Mitigation |
| --- | --- | --- | --- | --- |
| R1 | A decoy account that accepts logins (Fig. 2, session\_opened and sudo) hands the attacker a real shell on the host | Security, ambiguous method | High | Settle Q2 first. Options: locked account (only failures observed, so the session and sudo actions cannot be reproduced live); login jailed into a container; or the whole decoy host as a disposable lab VM. Never grant sudo |
| R2 | The paper's 0.88 ms excludes Wazuh log collection, transport and active-response dispatch, so live latency will be much higher | Performance, reproducibility | High | Report harness and live latency separately (E7, E9); never present live results as reproducing Table VII |
| R3 | Full action vocabulary not published | Missing information | Medium | Use the 11-action draft (5.1); confirm with the authors (Q1); keep it in one file |
| R4 | Corpora, harness and rules not public | Unavailable data | Medium | Rebuild to the Sec. VII-A description, ask the authors, document every choice |
| R5 | How an attacker moves between Cowrie's emulated shell and the real host's auth.log and auditd is unexplained (Fig. 2) | Ambiguous method | Medium | Treat the network and the system/data paths as separate attack paths in the corpora; clarify Q3 |
| R6 | Honeytoken read by legitimate software (backup, antivirus, Wazuh file-integrity checks, configuration management) produces a false positive | Performance | Medium | Add these to the benign corpus; exclude known agents in the auditd rule (for example by excluding their exe or auid), documenting each exclusion as a limitation |
| R7 | Live Wazuh issues one alert per event (deepest matching rule), so a critical alert from 100210 may lose the per-layer ATT&CK tags | Integration | Medium | Check with wazuh-logtest; possible fix is per-layer critical rules or repeating the tags (Q8), labelled as an extension |
| R8 | Wazuh, Cowrie or Python version differences (AR message format, JSON decoding, OS support for Ubuntu 26.04) | Infrastructure | Medium | Pin versions in Stage 1; record substitutions; contract tests on AR input |
| R9 | Wazuh server resource needs exceed the lab machine | Computational | Medium | Size against Wazuh's published requirements; use the official single-node Docker deployment for the server if needed |
| R10 | Python start-up cost on every active-response call limits live throughput | Performance | Low | Acceptable at decoy event rates; optionally a small socket relay to a long-running pipeline (extension) |
| R11 | Python rule evaluator behaves differently from real Wazuh | Reproducibility | Medium | Cross-check every corpus event with wazuh-logtest in Stage 4 |
| R12 | Attackers fingerprint Cowrie and avoid it (Sec. III-A, \[7\] to \[9\]) | Limitation of the method | Low for this project | Out of scope; record as a known limitation |
| R13 | Root-level attacker tampers with logs or the agent | Trusted computing base | Low for this project | Out of scope as in the paper; log permissions and remote forwarding reduce the exposure |
| R14 | Fake admin page accidentally stores credentials or trusts spoofed headers | Security | Medium | Security tests in T08; code review |
| R15 | fsync-bound throughput varies with storage (the paper saw 10x slower on a non-native filesystem; its kernel string suggests WSL2) | Performance, reproducibility | Low | Record filesystem and storage details; run on a native ext4 VM disk |
| R16 | Lab traffic leaks to real networks | Security | Medium | Host-only network, no NAT once provisioning is done, snapshots |

## 14. Expected deliverables

| Deliverable | Contents | Stage |
| --- | --- | --- |
| Source repository | Shared tier, four adapters, Flask decoy, pipeline, evaluation package | 2 to 3 |
| Test suite | Unit, adapter, consistency, pipeline, property, integration, security, pinned evaluation tests | 2 to 5 |
| Corpora and generators | Native samples, attack corpus (12 sessions), benign corpus (1,050), seeds | 3, 7 |
| Deployment kit | Wazuh rules and configuration snippets, AR wrapper, auditd rule, Cowrie configuration, systemd units, honeytoken generator, lab provisioning | 4 |
| Reproduction report | Our values beside Tables V to VII, environment details, every difference explained, extensions labelled | 7 |
| Documentation | README, architecture, lab setup, operations runbook, knowledge base guide, reproduction guide | 8 |

## 15. Open questions and clarifications

| ID | Question | Why it matters | Who can answer |
| --- | --- | --- | --- |
| Q1 | What is the full list of actions per decoy, with native triggers? Is the 11-action draft in 5.1 right? | Freezes the knowledge base, rules and corpora | Authors, or your sign-off |
| Q2 | How should the decoy account behave: locked, jailed login, or a sacrificial VM? And how do Cowrie and real sshd share the host's ports? | Safety, and whether session and sudo events can be reproduced live (R1) | You, then the authors |
| Q3 | In Fig. 2, how does an attacker in Cowrie's emulated shell produce real auth.log and auditd events? | Corpus session design (R5) | Authors |
| Q4 | How should "low" severity be weighted in Eq. 3? No action uses it | Prevents an undefined case in ID | Authors |
| Q5 | Is `schema_version` inside or outside the `mirage_mesh` object (Listing 1 against Table II)? | Envelope format and the Wazuh field paths | Authors, or we decide |
| Q6 | How were the non-lookalike benign observations split across categories? | Comparability of E4 | Authors |
| Q7 | Should sub-technique IDs (for example T1548.003) be allowed? | Schema regex and rule tags | You |
| Q8 | In live Wazuh, should critical alerts keep the per-layer ATT&CK tags (rule design change)? | Dashboard accuracy (R7) | You |
| Q9 | What are Fig. 2 steps 1 to 3? They are cut off in the copy provided | A possible twelfth action | Authors, or a full-resolution figure |
| Q10 | What rule levels did the authors use for 100200 to 100210? | Wazuh alert priority | Authors |
| Q11 | Will the authors share the harness, corpora and rules? | Direct comparison instead of a rebuild | Authors |
| Q12 | Where does the Wazuh manager run: on the decoy host or a separate server? | Lab topology | Authors, or we decide (separate VM recommended) |
| Q13 | How exactly is d(e) defined in the harness: injection to notify, or something else? | NL comparability | Authors |
| Q14 | Is the target to reproduce the paper (an academic report), to build a demonstrable product, or both? | Sets the weight given to Stages 4 and 8 | You |

## PROJECT READINESS REVIEW

**Verdict: ready to start implementation**, subject to two quick decisions: sign-off on the action list (Q1) and the decoy-account design (Q2). Everything else can be decided during development without rework.

**What we know**

- The full architecture, the 13-field schema, both algorithms, the severity rules, the rule IDs, all six equations and every reported figure. All the arithmetic checks out (2.7).
- Which technologies and versions the paper used.
- How the corpora were composed, though not their exact contents.

**What we still need to clarify**

- Must answer before T06: Q1 (action list), Q5 (envelope).
- Must answer before T14: Q2 (decoy account and ports), Q12 (Wazuh topology).
- Can wait: Q3, Q4, Q6 to Q11, Q13. Q14 sets priorities.

**What can be implemented immediately:** T01 to T05 (scaffold, schema, knowledge base loader using the draft actions, emitter, normalize()). None of these depend on the open questions in a way that would cause rework.

**What needs further research**

- Safe decoy-account design (R1).
- Exact active-response message format and rule-inheritance behaviour in the installed Wazuh version (R7, R8).
- auditd exclusions for legitimate readers of the honeytoken (R6).
- How to make live latency comparable with the harness (R2).

**Technical feasibility:** high. The work is standard Python and Linux system integration with mature tools, and needs no GPU, no dataset and no new algorithm. The only parts that cannot be reproduced exactly are the authors' private corpora and the host-dependent timings, and both are handled in Section 12.

**Recommended development sequence**

1. T01 to T05: foundation (schema, knowledge base, emitter, normalize()).
2. Confirm Q1 and Q5, then T06 to T09: the four adapters.
3. T10 and T11: rules with the consistency test, then handler and pipeline. The research contribution is now complete as a library.
4. T12 and T13: corpora and harness, then run E1 to E8 for the first reproduction report.
5. Confirm Q2 and Q12, then T14: live lab.
6. T15: live validation (E9, E10), final report and documentation.

Implementation will not start until you approve this plan.

---

## Corrections and decisions recorded during implementation

- **JSON Schema (correction to 11.5):** the layer-to-type pairing *can* be expressed in JSON Schema
  via `allOf` / `if` / `then`; `decoy_alert_event.schema.json` now does so. The per-decoy closed
  action set still lives in the knowledge base (`kb/loader.validate_against_kb`).
- **Per-decoy log names (review T05a):** logs are `<decoy_id>.jsonl`, not `<layer>.jsonl`.
- **Table III enforcement (review T05a):** every KB row has an `action_class`; the loader checks
  presence -> medium, credential_submission -> high, auth_success / command_exec / honeytoken_read -> critical.
- **schema_version layout (Q5):** the paper's Listing 1 has it outside `mirage_mesh`; we now emit it OUTSIDE, exactly as Listing 1 (decision reopened and changed after T13); the earlier inside layout is still accepted as input.
- **Pipeline (T11):** AlertPipeline must call `validate_against_kb()` on events rebuilt from Wazuh and drop failures.
