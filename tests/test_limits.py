"""Boundary tests for the hard limits enforced by the emulator and MCP tools."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))
from common import build, nm_addr  # noqa: E402

from emu_mcp import server  # noqa: E402
from emu_mcp.emulator import (  # noqa: E402
    MAX_ARGS,
    MAX_INSNS_LIMIT,
    MAX_TIMEOUT_MS,
    MAX_TRACE_PAGE,
    SESSION,
)
from emu_mcp.loader import load_binary  # noqa: E402

SAMPLE_BIN = os.path.join(TESTS, "sample_x64")


def ensure_binary():
    if not os.path.exists(SAMPLE_BIN):
        build(os.path.join(TESTS, "sample.c"), SAMPLE_BIN, "x86_64-linux-gnu-gcc")
    if not os.path.exists(SAMPLE_BIN):
        pytest.skip("x86_64-linux-gnu-gcc is not available; ELF fixtures cannot be built")
    SESSION.reset()
    SESSION.load(SAMPLE_BIN)
    return nm_addr(SAMPLE_BIN, "add")


def test_instruction_and_timeout_limits():
    add = ensure_binary()
    with pytest.raises(ValueError, match="max_insns"):
        SESSION.run(add, args=[1, 2], max_insns=MAX_INSNS_LIMIT + 1)
    with pytest.raises(ValueError, match="timeout_ms"):
        SESSION.run(add, args=[1, 2], timeout_ms=MAX_TIMEOUT_MS + 1)
    # Values on the boundary are accepted by validation and the caller still
    # needs an explicit permit; no execution happens when the cap is rejected.
    assert SESSION.run(add, args=[1, 2], max_insns=1)["stop_reason"] == (
        "instruction limit exceeded"
    )


def test_argument_count_and_address_validation():
    add = ensure_binary()
    with pytest.raises(ValueError, match="arguments"):
        SESSION.run(add, args=[0] * (MAX_ARGS + 1))
    with pytest.raises(ValueError, match="func_addr"):
        SESSION.run(-1)


def test_arch_override_must_match_detected_architecture():
    ensure_binary()
    loaded = load_binary(SAMPLE_BIN, arch="x64")
    assert loaded.arch == "x64"
    with pytest.raises(ValueError, match="does not match detected binary architecture 'x64'"):
        load_binary(SAMPLE_BIN, arch="x86")


def test_trace_page_limit():
    add = ensure_binary()
    with pytest.raises(ValueError, match="limit"):
        SESSION.trace(add, args=[1, 2], limit=MAX_TRACE_PAGE + 1)
    with pytest.raises(ValueError, match="limit"):
        SESSION.trace(add, args=[1, 2], limit=0)


def test_mcp_tools_surface_limit_errors():
    add = ensure_binary()
    assert server.emu_run(add, [1, 2], None, MAX_INSNS_LIMIT + 1).startswith("error:")
    assert server.emu_run(add, [1, 2], None, 100, MAX_TIMEOUT_MS + 1).startswith("error:")
    assert server.emu_run(add, [0] * (MAX_ARGS + 1)).startswith("error:")
    assert server.emu_trace(add, [1, 2], None, MAX_TRACE_PAGE + 1).startswith("error:")


def test_mcp_accepts_valid_calls():
    add = ensure_binary()
    result = server.emu_run(add, [5, 7], None, 1000, 1000)
    assert '"return_value": 12' in result, result
