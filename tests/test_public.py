"""Public smoke tests for the eBPF cgroup lifecycle."""

from __future__ import annotations

from bpfprog import (
    advance,
    evaluate_attach,
    map_update,
    new_context,
    parse_program,
    verify_program,
)


def _program(**over):
    raw = {
        "apiVersion": "bpf-cg/1",
        "program": "filter",
        "type": "cgroup_skb",
        "cgroup": "/sys/fs/cgroup/app.slice",
        "attach": "ingress",
        "license": "GPL",
        "insns": [{"op": "mov", "reg": 0}, {"op": "jmp", "target": 2}, {"op": "exit"}],
        "map": {"map": "counts", "max_entries": 2, "key_size": 4, "value_size": 8},
    }
    raw.update(over)
    return raw


def _state(**over):
    raw = {
        "cgroup": "/sys/fs/cgroup/app.slice",
        "programs": [],
        "max_programs": 2,
    }
    raw.update(over)
    return raw


def test_public_api_version_must_match_exactly() -> None:
    assert parse_program(_program()) is not None
    assert parse_program(_program(apiVersion="bpf-cg/1x")) is None


def test_public_license_must_be_gpl() -> None:
    assert parse_program(_program(license="MIT")) is None
    assert parse_program(_program(license="")) is None


def test_public_program_must_end_with_exit() -> None:
    raw = parse_program(_program(insns=[{"op": "mov", "reg": 0}]))
    assert verify_program(raw)["ok"] is False


def test_public_map_rejects_overflow() -> None:
    program = parse_program(_program())
    state = {
        "entries": {},
        "max_entries": 1,
        "key_size": 4,
        "value_size": 8,
    }
    first = map_update(state, 1, 1)
    assert first is not None
    assert map_update(first, 2, 2) is None
    assert map_update(first, 1, 5)["entries"][1] == 5


def test_public_cgroup_must_match_exactly() -> None:
    program = parse_program(_program())
    assert evaluate_attach(program, _state())["allowed"] is True
    other = _state(cgroup="/sys/fs/cgroup/other.slice")
    assert evaluate_attach(program, other)["reason"] == "cgroup-mismatch"