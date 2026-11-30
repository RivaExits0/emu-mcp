"""Temporary CI diagnostics (not part of the final change)."""

import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from common import TESTS, TOOLCHAIN, build  # noqa: E402
from emu_mcp.emulator import SESSION  # noqa: E402


def test_ci_debug_x64():
    binary = build(os.path.join(TESTS, "abi.c"), os.path.join(TESTS, "abi_x64"),
                   TOOLCHAIN["x64"][0])
    print("binary:", binary)
    try:
        ver = subprocess.run(["x86_64-linux-gnu-gcc", "--version"],
                             capture_output=True, text=True).stdout.splitlines()
        print("compiler:", ver[0] if ver else "?")
    except Exception as exc:  # pragma: no cover
        print("compiler lookup failed:", exc)
    try:
        dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", binary],
                             capture_output=True, text=True).stdout
        start = dis.find("<mix_args>:")
        print("MIX_ARGS DISASM:\n", dis[start:start + 1500])
    except Exception as exc:  # pragma: no cover
        print("objdump failed:", exc)

    SESSION.reset()
    SESSION.load(binary)
    print("format:", SESSION.loaded.format, "arch:", SESSION.arch,
          "abi:", SESSION.calling_convention())
    addr = SESSION.loaded.symbols["mix_args"]
    print("mix_args addr:", hex(addr))
    result = SESSION.run(addr, args=[1, 2.5, 3, 4.5])
    print("instructions:", result["instruction_count"], "stop:", result["stop_reason"])
    for reg in ("rdi", "rsi", "rdx", "rcx", "xmm0", "xmm1", "xmm2", "xmm3"):
        bits = result["registers"].get(reg)
        if bits is None:
            print(reg, "missing")
            continue
        as_double = struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]
        print(reg, hex(bits), "as double:", as_double)
    raise AssertionError("diagnostic run")
