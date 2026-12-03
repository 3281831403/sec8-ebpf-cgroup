"""eBPF cgroup program lifecycle: parsing, verification, map state and attachment.

The module models the handoff contract (值守笔记 11/19):

* manifest version is matched as one whole string;
* program/map names use ``[a-z0-9-_.]`` with non-separator ends;
* program type and attach direction come from closed enums;
* cgroup paths live under the agreed root with bounded length, no ``..``
  component and no trailing slash;
* only the exact agreed license (``GPL``) is accepted;
* instructions are bounded in count, use only the five ops, forward-only
  in-range jumps, whitelisted calls and a terminal ``exit``;
* map declarations carry capacity/key-width/value-width bounds and writes
  are width-checked unsigned insert/overwrite with capacity semantics;
* attachment requires exact cgroup equality plus duplicate/per-cgroup caps;
* the five stages advance exactly one step at a time with checkpoint/rollback;
* the fingerprint is order-independent for map writes and mounted programs.
"""

from __future__ import annotations

import copy
import hashlib
import json
import string

# ---------------------------------------------------------------- constants
STAGES = ("received", "parsed", "verified", "attached", "armed")
API_VERSION = "bpf-cg/1"
# The wire value pinned by the public fixtures and the task contract: the
# license clause ("通用公共许可") denotes GPL, whose agreed literal is "GPL".
LICENSE_GPL = "GPL"
PROGRAM_TYPES = ("cgroup_skb", "cgroup_sock")  # socket filter / socket connect
ATTACH_POINTS = ("ingress", "egress")           # ingress / egress
INSN_OPS = ("mov", "load", "jmp", "call", "exit")
HELPERS = ("bpf_map_update_elem", "bpf_get_current_pid_tgid")
MAX_INSNS = 4096
MAX_ENTRIES = 1024
MAX_VALUE_SIZE = 64
CGROUP_ROOT = "/sys/fs/cgroup/"
MAX_PATH = 128
MAX_REG = 10

_NAME_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_.")


# ---------------------------------------------------------------- helpers
def _is_int(value):
    """True only for genuine integers; ``bool`` is not accepted as an int."""
    return isinstance(value, int) and not isinstance(value, bool)


def _name_ok(name):
    """Validate a program/map name.

    The contract fixes the character alphabet and the separator edge rule
    but states no length cap, so none is imposed here.
    """
    if not isinstance(name, str) or not name:
        return False
    if name[0] in "-_." or name[-1] in "-_.":
        return False
    return all(ch in _NAME_CHARS for ch in name)


def _cgroup_ok(path):
    """Validate a cgroup path against the structural contract.

    Must start with the agreed root (including its trailing slash), be
    1..128 characters long, contain no ``..`` *path component* (so names
    such as ``..foo`` stay legal) and not end with a slash.
    """
    if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH:
        return False
    if not path.startswith(CGROUP_ROOT):
        return False
    if path.endswith("/"):
        return False
    if any(part == ".." for part in path.split("/")):
        return False
    return True


# ---------------------------------------------------------------- parsing
def parse_program(raw):
    """Parse one program description into a canonical record.

    Returns ``None`` when any contract field is missing or out of range.
    """
    if not isinstance(raw, dict):
        return None

    # The manifest version must equal the agreed value as a whole string.
    if raw.get("apiVersion") != API_VERSION:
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

    # Only the exactly-agreed GPL license is loaded; everything else refused.
    if raw.get("license") != LICENSE_GPL:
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
            if not _is_int(target):
                return None
            folded.append({"op": op, "target": target})
        elif op == "call":
            helper = insn.get("helper")
            if helper not in HELPERS:
                return None
            folded.append({"op": op, "helper": helper})
        elif op in ("mov", "load"):
            reg = insn.get("reg")
            if not _is_int(reg) or not 0 <= reg <= MAX_REG:
                return None
            folded.append({"op": op, "reg": reg})
        else:  # exit carries no operands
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
    if not _is_int(max_entries) or not 1 <= max_entries <= MAX_ENTRIES:
        return None
    if not _is_int(key_size) or key_size not in (4, 8):
        return None
    if not _is_int(value_size) or not 1 <= value_size <= MAX_VALUE_SIZE:
        return None

    return {
        "apiVersion": API_VERSION,
        "program": name,
        "type": kind,
        "cgroup": cgroup,
        "attach": attach,
        "license": LICENSE_GPL,
        "insns": folded,
        "map": {
            "map": map_name,
            "max_entries": max_entries,
            "key_size": key_size,
            "value_size": value_size,
        },
    }


# ---------------------------------------------------------------- verification
def verify_program(program):
    """Run the simulated verifier over a parsed (or hand-built) program."""
    invalid = {"ok": False, "reason": "invalid-program"}
    if not isinstance(program, dict):
        return invalid
    insns = program.get("insns")
    if not isinstance(insns, list) or not 1 <= len(insns) <= MAX_INSNS:
        return invalid

    for index, insn in enumerate(insns):
        if not isinstance(insn, dict):
            return invalid
        op = insn.get("op")
        if op not in INSN_OPS:
            return invalid
        if op == "jmp":
            target = insn.get("target")
            if not _is_int(target):
                return {"ok": False, "reason": "bad-jump"}
            # Target must be strictly ahead of the current index and inside
            # the instruction list (index < target < len).
            if target <= index or target >= len(insns):
                return {"ok": False, "reason": "jump-out-of-range"}
        elif op == "call":
            # Defense in depth: parsed programs already passed the whitelist,
            # but verify may receive records built by other callers.
            if insn.get("helper") not in HELPERS:
                return {"ok": False, "reason": "bad-call"}

    # The last instruction must always be an exit.
    if insns[-1].get("op") != "exit":
        return {"ok": False, "reason": "missing-exit"}
    return {"ok": True, "reason": "ok"}


# ---------------------------------------------------------------- map state
def map_update(state, key, value):
    """Insert or overwrite one map entry and return a *new* state.

    Keys/values are unsigned integers fitting the declared byte widths.
    Overwriting an existing key never consumes capacity; a brand-new key is
    refused once ``len(entries) == max_entries``.  The input state is never
    mutated.
    """
    if not isinstance(state, dict):
        return None
    entries = state.get("entries")
    max_entries = state.get("max_entries")
    key_size = state.get("key_size")
    value_size = state.get("value_size")
    if not isinstance(entries, dict):
        return None
    if not _is_int(max_entries) or not 1 <= max_entries <= MAX_ENTRIES:
        return None
    if not _is_int(key_size) or key_size not in (4, 8):
        return None
    if not _is_int(value_size) or not 1 <= value_size <= MAX_VALUE_SIZE:
        return None
    if not _is_int(key) or key < 0 or key >= 256 ** key_size:
        return None
    if not _is_int(value) or value < 0 or value >= 256 ** value_size:
        return None
    if key not in entries and len(entries) >= max_entries:
        return None

    updated = dict(entries)
    updated[key] = value
    return {
        "entries": updated,
        "max_entries": max_entries,
        "key_size": key_size,
        "value_size": value_size,
    }


def map_lookup(state, key):
    """Read one map entry; missing keys (and malformed arguments) yield ``None``."""
    if not isinstance(state, dict) or not _is_int(key):
        return None
    entries = state.get("entries")
    if not isinstance(entries, dict):
        return None
    return entries.get(key)


# ---------------------------------------------------------------- attachment
def evaluate_attach(program, state):
    """Decide whether a verified program may attach to the cgroup ``state``."""
    invalid = {"allowed": False, "reason": "invalid-attach"}
    if not isinstance(program, dict) or not isinstance(state, dict):
        return invalid

    cgroup = state.get("cgroup")
    programs = state.get("programs")
    max_programs = state.get("max_programs")
    if not _cgroup_ok(cgroup) or not isinstance(programs, list):
        return invalid
    if not _is_int(max_programs) or max_programs < 0:
        return invalid

    # The declared location and the target must be exactly equal -- never a
    # substring / prefix / containment match (a missing layer is a mismatch).
    if program.get("cgroup") != cgroup:
        return {"allowed": False, "reason": "cgroup-mismatch"}

    name = program.get("program")
    if name in programs:
        return {"allowed": False, "reason": "already-attached"}
    if len(programs) >= max_programs:
        return {"allowed": False, "reason": "too-many-programs"}
    return {"allowed": True, "reason": "ok"}


# ---------------------------------------------------------------- lifecycle FSM
def new_context():
    """Create a fresh attach context parked at the ``received`` stage."""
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
    """Snapshot the current successful stage (deep copies of its payloads)."""
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "program": copy.deepcopy(ctx["program"]),
        "target": copy.deepcopy(ctx["target"]),
        "map": copy.deepcopy(ctx["map"]),
    }


def advance(ctx, stage, payload=None):
    """Advance exactly one stage forward.

    Any move that is not the immediate next stage -- a skip, a replay of the
    current stage or a backward move -- is recorded as
    ``out-of-order:<stage>`` in the audit and leaves the context unchanged
    (the audit line itself is the required record).
    """
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) != current + 1:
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
    """Restore the checkpoint of the most recent successful stage.

    Because every successful advance refreshes the checkpoint (including the
    ``armed`` stage with its map), a late rollback restores the armed state
    instead of wiping the already-armed map.
    """
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None

    ctx["stage"] = checkpoint.get("stage")
    ctx["program"] = copy.deepcopy(checkpoint.get("program"))
    ctx["target"] = copy.deepcopy(checkpoint.get("target"))
    ctx["map"] = copy.deepcopy(checkpoint.get("map"))
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


# ---------------------------------------------------------------- fingerprint
def _fingerprint(program, state, map_state):
    """Canonical sha256 fingerprint of the contract-determined state.

    Map entries are ordered by numeric key and mounted programs by name, so
    write/insertion order cannot influence the digest.
    """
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
        "entries": [[str(key), entries[key]] for key in sorted(entries)],
    }
    blob = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- end-to-end
def run_attach(raw, state):
    """Drive one attach through received -> parsed -> verified -> attached -> armed.

    Returns a structured result; the input ``state`` is never mutated and a
    fresh context is used per call, so repeated identical inputs produce
    identical stages and fingerprints.
    """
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

    advance(
        ctx,
        "verified",
        {"target": state.get("cgroup") if isinstance(state, dict) else None},
    )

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
    # Every armed map starts with the sentinel entry (key 1, value 1), which
    # fits every legal key/value width.
    map_state = map_update(map_state, 1, 1)
    if map_state is None:
        ctx["audit"].append("arm-failed")
        return result()

    seeds = state.get("map_seed") if isinstance(state, dict) else None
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
