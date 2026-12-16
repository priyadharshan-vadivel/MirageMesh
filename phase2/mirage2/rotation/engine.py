"""Make-before-break rotation engine (section 6.4).

  1 LOCK  2 GENERATE  3 VALIDATE  4 PREPARE  5 VERIFY  6 SWITCH  7 RETIRE  8 COMMIT
  Any failure in steps 2-6: remove the new decoy, keep the old one, log the reason.

A rotation of several layers is all-or-nothing: either every requested layer
moves to the new generation, or none does.

RETIRE is scheduled, not immediate: after SWITCH the state is committed with the
old decoy in `retiring` (still present and monitored); it is removed once its grace
period has passed (retire_due), and the state is committed again.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field

from .. import profiles, schema
from ..backends.base import RotationRefused
from ..pipeline import Pipeline
from ..sinks import SyncJsonlSink
from ..state import StateStore
from . import layer_logic

LAYERS = schema.LAYERS
STATE_FORMAT = 1


@dataclass
class RotationResult:
    ok: bool
    action: str
    generation: int
    layers: list
    reason: str
    error: str | None = None
    failed_step: str | None = None
    details: dict = field(default_factory=dict)


class _StepFailed(Exception):
    def __init__(self, step, msg):
        self.step = step
        super().__init__(msg)


def _summary(profile: dict | None) -> dict | None:
    """What may be written to rotation.jsonl about a profile: no generated secrets."""
    if not profile:
        return None
    keep = {
        "network": ("banner", "hostname", "port", "os"),
        "system": (),
        "software": ("route", "template", "title"),
        "data": ("path", "kind", "audit_key"),
    }[profile["layer"]]
    s = {"decoy_id": profile["decoy_id"], **{k: profile[k] for k in keep}}
    if profile["layer"] == "network":
        s["usernames"] = [c["username"] for c in profile["credentials"]]
    if profile["layer"] == "system":
        s["accounts"] = [a["name"] for a in profile["accounts"]]
    return s


class RotationEngine:
    def __init__(self, cfg, backend: dict, store: StateStore, pipeline: Pipeline,
                 rng=None, clock=time.time):
        self.cfg = cfg
        self.backend = backend
        self.store = store
        self.pipeline = pipeline
        self.rng = rng or random.SystemRandom()
        self.clock = clock
        self.host = cfg.host
        self.grace = float(cfg["rotation"]["retire_grace_seconds"])
        self.lock_timeout = float(cfg["rotation"]["lock_timeout_seconds"])
        self.rotation_log_path = cfg.home / "logs" / "rotation.jsonl"
        self._rotlog = SyncJsonlSink(self.rotation_log_path)

    # ------------------------------------------------------------- helpers
    def _log(self, **rec):
        self._rotlog.write({"ts": schema.utc_now(), "backend": self.cfg.backend, "host": self.host, **rec})

    def _avoid(self, state, layer) -> dict:
        ls = state["layers"].get(layer, {})
        used = [ls.get("active")] + [r["profile"] for r in ls.get("retiring", [])]
        used = [p for p in used if p] + ls.get("recent", [])
        return {
            "ports": {p["port"] for p in used if "port" in p},
            "routes": {p["route"] for p in used if "route" in p},
            "paths": {p["path"] for p in used if "path" in p},
        }

    # ------------------------------------------------------------- public API
    def init(self, role: str, layers=LAYERS) -> RotationResult:
        with self.store.lock(self.lock_timeout):
            if self.store.exists():
                st = self.store.load()
                if st.get("generation", 0) >= 1:
                    raise RuntimeError(f"already initialised at {self.store.path}")
            state = {"format": STATE_FORMAT, "host": self.host, "role": role,
                     "backend": self.cfg.backend, "generation": 0, "layers": {},
                     "pending": None, "created_at": schema.utc_now(), "last_rotation": None}
            self.store.save(state)
            return self._transaction(state, list(layers), reason=f"init role={role}", action="init")

    def rotate(self, layers=None, reason="manual") -> RotationResult:
        with self.store.lock(self.lock_timeout):
            state = self.store.load()
            self._recover(state)
            self._retire_due(state, self.clock())
            layers = list(layers or LAYERS)
            for l in layers:
                if l not in state["layers"]:
                    raise ValueError(f"layer {l!r} is not deployed on this host")
            return self._transaction(state, layers, reason=reason, action="rotate")

    def recover(self) -> list:
        """Compare the state file with what really runs; clean up half-finished work."""
        with self.store.lock(self.lock_timeout):
            state = self.store.load()
            actions = self._recover(state)
            actions += [f"retired {d}" for d in self._retire_due(state, self.clock())]
            return actions

    def retire_due(self, now=None) -> list:
        with self.store.lock(self.lock_timeout):
            state = self.store.load()
            return self._retire_due(state, self.clock() if now is None else now)

    def status(self) -> dict:
        state = self.store.load()
        out = {"backend": state["backend"], "host": state["host"], "role": state["role"],
               "generation": state["generation"], "pending": state["pending"],
               "last_rotation": state.get("last_rotation"), "layers": {}}
        for l in [x for x in LAYERS if x in state["layers"]]:
            ls = state["layers"][l]
            b = self.backend[l]
            cur = b.current()
            out["layers"][l] = {
                "decoy_id": ls["active"]["decoy_id"],
                "backend_current": cur,
                "monitored": cur in b.monitored(),
                "retiring": [r["decoy_id"] for r in ls["retiring"]],
                "summary": _summary(ls["active"]),
            }
        return out

    # ------------------------------------------------------------- transaction
    def _transaction(self, state, layers, *, reason, action) -> RotationResult:
        gen = state["generation"] + 1
        old = {l: state["layers"].get(l, {}).get("active") for l in layers}
        new, touched = {}, []
        step = "preflight"
        started = self.clock()
        self._log(action=f"{action}_start", generation=gen, layers=layers, reason=reason)
        try:
            for l in layers:
                self.backend[l].preflight()

            step = "generate"
            for l in layers:
                new[l] = profiles.generate(l, gen, previous=old[l], rng=self.rng,
                                           avoid=self._avoid(state, l))

            step = "validate"
            for l in layers:
                errors = schema.validate_event(layer_logic(l).sample_event(new[l], host=self.host))
                if errors:
                    raise _StepFailed("validate", f"{l}: sample event invalid: {errors}")

            # intent journal: lets a restart clean up if we are killed from here on
            state["pending"] = {"generation": gen, "action": action, "reason": reason,
                                "started_at": schema.utc_now(),
                                "layers": {l: {"new": new[l], "old": old[l]} for l in layers}}
            self.store.save(state)

            step = "prepare"
            for l in layers:
                touched.append(l)
                self.backend[l].prepare(new[l])

            step = "verify"
            verify_details = {}
            for l in layers:
                ok, detail = self.backend[l].verify(new[l])
                verify_details[l] = detail
                if not ok:
                    raise _StepFailed("verify", f"{l}: {detail.get('reason', 'self-test failed')}")

            step = "switch"
            for l in layers:
                self.backend[l].switch(new[l], old[l])
        except Exception as exc:  # noqa: BLE001 - every failure must roll back
            failed = exc.step if isinstance(exc, _StepFailed) else step
            msg = str(exc) or type(exc).__name__
            if isinstance(exc, RotationRefused):
                failed = "preflight"
            rollback_errors = []
            for l in reversed(touched):
                try:
                    self.backend[l].rollback(new[l], old[l])
                except Exception as rexc:  # noqa: BLE001
                    rollback_errors.append(f"{l}: {rexc}")
            if state.get("pending"):
                state["pending"] = None
                self.store.save(state)
            self._log(action=action, ok=False, generation=state["generation"], attempted_generation=gen,
                      layers=layers, reason=reason, failed_step=failed, error=msg,
                      rollback_errors=rollback_errors,
                      kept={l: (old[l] or {}).get("decoy_id") for l in layers})
            return RotationResult(False, action, state["generation"], layers, reason,
                                  error=msg, failed_step=failed)

        self._commit(state, gen, new, old, layers, reason, action)
        self._log(action=action, ok=True, generation=gen, layers=layers, reason=reason,
                  duration_ms=round((self.clock() - started) * 1000, 1),
                  verify=verify_details,
                  changes={l: {"old": _summary(old[l]), "new": _summary(new[l])} for l in layers})
        self._retire_due(state, self.clock())
        return RotationResult(True, action, gen, layers, reason, details={"verify": verify_details})

    def _commit(self, state, gen, new, old, layers, reason, action):
        now = self.clock()
        for l in layers:
            ls = state["layers"].setdefault(l, {"active": None, "retiring": [], "recent": []})
            if old[l]:
                ls["retiring"].append({"decoy_id": old[l]["decoy_id"], "profile": old[l],
                                       "retire_after": now + self.grace})
                ls["recent"] = ([_summary(old[l])] + ls.get("recent", []))[:3]
            ls["active"] = new[l]
        state["generation"] = gen
        state["pending"] = None
        state["last_rotation"] = {"generation": gen, "action": action, "reason": reason,
                                  "layers": layers, "at": schema.utc_now()}
        self.store.save(state)

    # ------------------------------------------------------------- retire
    def _retire_due(self, state, now) -> list:
        done = []
        for l, ls in state["layers"].items():
            for r in list(ls["retiring"]):
                if r["retire_after"] > now:
                    continue
                try:
                    self.backend[l].retire(r["decoy_id"])
                except Exception as exc:  # noqa: BLE001 - keep it listed, try again later
                    self._log(action="retire", ok=False, decoy_id=r["decoy_id"], error=str(exc))
                    continue
                ls["retiring"].remove(r)
                done.append(r["decoy_id"])
                self.store.save(state)
                self._log(action="retire", ok=True, decoy_id=r["decoy_id"])
        return done

    # ------------------------------------------------------------- recovery
    def _recover(self, state) -> list:
        actions = []
        p = state.get("pending")
        if p:
            layers = list(p["layers"])
            all_switched = all(self.backend[l].current() == p["layers"][l]["new"]["decoy_id"]
                               for l in layers)
            if all_switched:
                new = {l: p["layers"][l]["new"] for l in layers}
                old = {l: p["layers"][l]["old"] for l in layers}
                self._commit(state, p["generation"], new, old, layers,
                             p["reason"] + " (completed after restart)", p["action"])
                actions.append(f"rolled forward generation {p['generation']}")
            else:
                for l in layers:
                    self.backend[l].rollback(p["layers"][l]["new"], p["layers"][l]["old"])
                state["pending"] = None
                self.store.save(state)
                actions.append(f"rolled back half-finished generation {p['generation']}")

        for l, ls in state["layers"].items():
            b = self.backend[l]
            active = ls["active"]
            present = b.present()
            for r in list(ls["retiring"]):
                if r["decoy_id"] not in present:
                    ls["retiring"].remove(r)
                    actions.append(f"{l}: {r['decoy_id']} already removed")
            if b.current() != active["decoy_id"] or active["decoy_id"] not in present:
                if active["decoy_id"] not in present:
                    b.prepare(active)
                    ok, detail = b.verify(active)
                    if not ok:
                        raise RuntimeError(f"{l}: cannot restore {active['decoy_id']}: {detail}")
                b.switch(active, None)
                actions.append(f"{l}: re-activated {active['decoy_id']}")
            keep = {active["decoy_id"]} | {r["decoy_id"] for r in ls["retiring"]}
            for orphan in sorted(b.present() - keep):
                b.retire(orphan)
                actions.append(f"{l}: removed leftover {orphan}")
        if actions:
            self.store.save(state)
            self._log(action="recover", ok=True, actions=actions)
        return actions


def build_engine(cfg, rng=None, clock=time.time) -> RotationEngine:
    home = cfg.home
    home.mkdir(parents=True, exist_ok=True)
    pipeline = Pipeline(home / "logs")
    if cfg.backend == "sim":
        from ..backends.sim import SimContext, build_sim_backend
        backend = build_sim_backend(SimContext(home, cfg.host, pipeline, cfg["web"], cfg["network"]))
    else:
        from ..backends.linux import build_linux_backend
        backend = build_linux_backend(cfg, pipeline)
    return RotationEngine(cfg, backend, StateStore(home / "state.json"), pipeline, rng=rng, clock=clock)
