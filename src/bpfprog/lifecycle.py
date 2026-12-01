"""eBPF cgroup program lifecycle: parsing, verification, map state and attachment."""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "verified", "attached", "armed")
API_VERSION = "bpf-cg/1"
PROGRAM_TYPES = ("cgroup_skb", "cgroup_sock")
ATTACH_POINTS = ("ingress", "egress")
INSN_OPS = ("mov", "load", "jmp", "call", "exit")
HELPERS = ("bpf_map_update_elem", "bpf_get_current_pid_tgid")
MAX_INSNS = 4096
MAX_ENTRIES = 1024
CGROUP_ROOT = "/sys/fs/cgroup/"
MAX_PATH = 128
_NAME_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_.")
_CGROUP_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_./")


def _name_ok(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if name[0] in "-_." or name[-1] in "-_.":
        return False
    return all(ch in _NAME_CHARS for ch in name)


def _cgroup_ok(path):
    if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH:
        return False
    if not path.startswith(CGROUP_ROOT):
        return False
    if path.endswith("/") or ".." in path:
        return False
    return all(ch in _CGROUP_CHARS for ch in path)


def parse_program(raw):
    """Parse one program description into a canonical record."""
    if not isinstance(raw, dict):
        return None
    if not str(raw.get("apiVersion", "")).startswith("bpf-cg"):
        return None
    name = raw.get("program")
    if not _name_ok(name):
        return None
    kind = raw.get("type")
    if kind not in PROGRAM_TYPES:
        return None
    cgroup = raw.get("cgroup")
    if not _cgroup_ok(cgroup):
        return None
    attach = raw.get("attach")
    if attach not in ATTACH_POINTS:
        return None
    license_name = raw.get("license")
    if not isinstance(license_name, str) or not license_name:
        return None
    insns = raw.get("insns")
    if not isinstance(insns, list) or not 1 <= len(insns) <= MAX_INSNS:
        return None
    folded = []
    for insn in insns:
        if not isinstance(insn, dict):
            return None
        op = insn.get("op")
        if op not in INSN_OPS:
            return None
        if op == "jmp":
            target = insn.get("target")
            if not isinstance(target, int) or isinstance(target, bool):
                return None
            folded.append({"op": op, "target": target})
        elif op == "call":
            helper = insn.get("helper")
            if helper not in HELPERS:
                return None
            folded.append({"op": op, "helper": helper})
        elif op in ("mov", "load"):
            reg = insn.get("reg")
            if not isinstance(reg, int) or isinstance(reg, bool) or not 0 <= reg <= 10:
                return None
            folded.append({"op": op, "reg": reg})
        else:
            folded.append({"op": op})
    map_spec = raw.get("map")
    if not isinstance(map_spec, dict):
        return None
    map_name = map_spec.get("map")
    max_entries = map_spec.get("max_entries")
    key_size = map_spec.get("key_size")
    value_size = map_spec.get("value_size")
    if not _name_ok(map_name):
        return None
    if not isinstance(max_entries, int) or isinstance(max_entries, bool):
        return None
    if not 1 <= max_entries <= MAX_ENTRIES:
        return None
    if key_size not in (4, 8):
        return None
    if not isinstance(value_size, int) or isinstance(value_size, bool):
        return None
    if not 1 <= value_size <= 64:
        return None
    return {
        "apiVersion": API_VERSION,
        "program": name,
        "type": kind,
        "cgroup": cgroup,
        "attach": attach,
        "license": license_name,
        "insns": folded,
        "map": {
            "map": map_name,
            "max_entries": max_entries,
            "key_size": key_size,
            "value_size": value_size,
        },
    }


def verify_program(program):
    """Run the simulated verifier over a parsed program."""
    invalid = {"ok": False, "reason": "invalid-program"}
    if not isinstance(program, dict):
        return invalid
    insns = program.get("insns")
    if not isinstance(insns, list) or not insns or len(insns) > MAX_INSNS:
        return invalid
    for index, insn in enumerate(insns):
        if insn.get("op") != "jmp":
            continue
        target = insn.get("target")
        if not isinstance(target, int) or isinstance(target, bool):
            return {"ok": False, "reason": "bad-jump"}
        if not 0 <= target < len(insns):
            return {"ok": False, "reason": "jump-out-of-range"}
    return {"ok": True, "reason": "ok"}


def map_update(state, key, value):
    """Insert or overwrite one map entry, returning a new state."""
    if not isinstance(state, dict):
        return None
    entries = state.get("entries")
    max_entries = state.get("max_entries")
    key_size = state.get("key_size")
    value_size = state.get("value_size")
    if not isinstance(entries, dict):
        return None
    if not isinstance(max_entries, int) or isinstance(max_entries, bool):
        return None
    if not isinstance(key, int) or isinstance(key, bool) or key < 0:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return None
    if key >= 256 ** key_size:
        return None
    updated = dict(entries)
    if key not in updated and len(updated) > max_entries:
        return None
    updated[key] = value
    return {
        "entries": updated,
        "max_entries": max_entries,
        "key_size": key_size,
        "value_size": value_size,
    }


def map_lookup(state, key):
    """Read one map entry."""
    if not isinstance(state, dict) or not isinstance(key, int):
        return None
    entries = state.get("entries")
    if not isinstance(entries, dict):
        return None
    return entries.get(key)


def evaluate_attach(program, state):
    """Check whether a verified program may be attached to the cgroup."""
    invalid = {"allowed": False, "reason": "invalid-attach"}
    if not isinstance(program, dict) or not isinstance(state, dict):
        return invalid
    cgroup = state.get("cgroup")
    programs = state.get("programs")
    max_programs = state.get("max_programs")
    if not _cgroup_ok(cgroup) or not isinstance(programs, list):
        return invalid
    if not isinstance(max_programs, int) or isinstance(max_programs, bool):
        return invalid
    if "/cgroup/" not in str(program.get("cgroup")) or "/cgroup/" not in cgroup:
        return {"allowed": False, "reason": "cgroup-mismatch"}
    name = program.get("program")
    if name in programs:
        return {"allowed": False, "reason": "already-attached"}
    if len(programs) >= max_programs:
        return {"allowed": False, "reason": "too-many-programs"}
    return {"allowed": True, "reason": "ok"}


def new_context():
    """Create a fresh attach context parked at the received stage."""
    return {
        "stage": "received",
        "program": None,
        "target": None,
        "map": None,
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "program": None,
            "target": None,
            "map": None,
        },
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "program": copy.deepcopy(ctx["program"]),
        "target": copy.deepcopy(ctx["target"]),
        "map": copy.deepcopy(ctx["map"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["program"] = copy.deepcopy(payload)
    elif stage == "verified":
        ctx["target"] = copy.deepcopy(payload.get("target"))
    elif stage == "attached":
        ctx["target"] = copy.deepcopy(payload.get("target"))
    elif stage == "armed":
        ctx["map"] = copy.deepcopy(payload.get("map"))
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["program"] = None
    ctx["target"] = None
    ctx["map"] = None
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(program, state, map_state):
    entries = (map_state or {}).get("entries") or {}
    payload = {
        "apiVersion": program.get("apiVersion"),
        "program": program.get("program"),
        "type": program.get("type"),
        "cgroup": program.get("cgroup"),
        "attach": program.get("attach"),
        "license": program.get("license"),
        "insns": program.get("insns"),
        "map": program.get("map"),
        "programs": sorted(state.get("programs") or []),
        "entries": [[str(key), entries[key]] for key in entries],
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_attach(raw, state):
    """Drive one attach: parse, verify, attach, arm the map."""
    ctx = new_context()

    def result(fingerprint=None):
        return {
            "program": (ctx.get("program") or {}).get("program"),
            "allowed": ctx["stage"] == "armed",
            "stage": ctx["stage"],
            "reason": "ok" if ctx["stage"] == "armed" else "rejected",
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    program = parse_program(raw)
    if program is None:
        ctx["audit"].append("parse-failed")
        return result()
    advance(ctx, "parsed", program)
    verdict = verify_program(program)
    if not verdict["ok"]:
        ctx["audit"].append("verify-failed:" + verdict["reason"])
        return result()
    advance(ctx, "verified", {"target": state.get("cgroup") if isinstance(state, dict) else None})
    decision = evaluate_attach(program, state)
    if not decision["allowed"]:
        ctx["audit"].append("attach-failed:" + decision["reason"])
        return result()
    attached = {
        "cgroup": state["cgroup"],
        "programs": list(state["programs"]) + [program["program"]],
        "max_programs": state["max_programs"],
    }
    advance(ctx, "attached", {"target": attached})
    map_state = {
        "entries": {},
        "max_entries": program["map"]["max_entries"],
        "key_size": program["map"]["key_size"],
        "value_size": program["map"]["value_size"],
    }
    map_state = map_update(map_state, 1, 1)
    if map_state is None:
        ctx["audit"].append("arm-failed")
        return result()
    seeds = state.get("map_seed")
    if seeds is not None:
        if not isinstance(seeds, (list, tuple)):
            ctx["audit"].append("arm-failed")
            return result()
        for pair in seeds:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                ctx["audit"].append("arm-failed")
                return result()
            map_state = map_update(map_state, pair[0], pair[1])
            if map_state is None:
                ctx["audit"].append("arm-failed")
                return result()
    advance(ctx, "armed", {"map": map_state})
    return result(_fingerprint(program, attached, map_state))