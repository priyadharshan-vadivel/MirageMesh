"""Throughput benchmarks (FR-A5). The plan does not define the paper's three runs (2,000 / 2,000 /
10,000 events), so the definitions below are OURS and must not be read as the paper's:

* ``adapter_emit``   2,000 events: native observation -> adapter -> emitter (fsync).
* ``rules_pipeline`` 2,000 events: decoded log line -> rules -> AR message -> AlertPipeline (no I/O but the
                     pipeline's own log/notifier writes).
* ``full_chain``    10,000 events: the complete harness chain.
Sequential, single process, unbatched; observations are cycled from the attack corpus.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from mirage_mesh.evaluation.harness import Harness
from mirage_mesh.evaluation.wazuh_standin import make_alert, make_ar_message


def _cycle(attack: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    return [attack[i % len(attack)] for i in range(n)]


def run_bench(attack: list[dict[str, Any]], work_dir: Path, n_small: int = 2000, n_full: int = 10000) -> dict[str, Any]:
    work_dir = Path(work_dir)
    out: dict[str, Any] = {}
    Harness(work_dir / "warm").warmup(attack)

    h = Harness(work_dir / "t1")
    obs = _cycle(attack, n_small)
    t = time.perf_counter()
    for o in obs:
        for ev in h.driver.inject(o["layer"], o["raw"]):
            h.emitter.append(ev)
    out["adapter_emit"] = {"events": n_small, "events_per_s": n_small / (time.perf_counter() - t)}

    h = Harness(work_dir / "t2")
    prepared = []
    for o in attack:  # pre-build decoded lines outside the timed region
        (ev,) = h.driver.inject(o["layer"], o["raw"])
        doc = json.loads(json.dumps(ev.to_envelope()))
        prepared.append((doc["mirage_mesh"], h.rules.pick_deepest(h.rules.matches(doc))))
    t = time.perf_counter()
    for i in range(n_small):
        fields, _ = prepared[i % len(prepared)]
        doc = {"mirage_mesh": fields}
        m = h.rules.pick_deepest(h.rules.matches(doc))
        assert m is not None
        h.pipeline.handle(make_ar_message(make_alert(fields, m)))
    out["rules_pipeline"] = {"events": n_small, "events_per_s": n_small / (time.perf_counter() - t)}

    h = Harness(work_dir / "t3")
    obs = _cycle(attack, n_full)
    t = time.perf_counter()
    for o in obs:
        h.run_attack(o)
    out["full_chain"] = {"events": n_full, "events_per_s": n_full / (time.perf_counter() - t)}
    return out
