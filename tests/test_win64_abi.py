"""Unit tests for SysV vs Microsoft x64 argument setup.

Windows PE x64 uses a different register assignment and reserves 32 bytes of
shadow space. These tests use a small fake engine so they run on any host.
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from emu_mcp.emulator import EmuSession, SENTINEL  # noqa: E402
from emu_mcp.loader import LoadedBinary  # noqa: E402


class FakeUc:
    def __init__(self):
        self.regs = {}
        self.mem = {}

    def reg_write(self, reg, value):
        self.regs[reg] = value

    def mem_write(self, addr, data):
        for offset, byte in enumerate(data):
            self.mem[addr + offset] = byte

    def read(self, addr, size):
        return bytes(self.mem.get(addr + i, 0) for i in range(size))


def _session(fmt):
    s = EmuSession()
    s.arch = "x64"
    s.loaded = LoadedBinary(path=f"test.{fmt}", arch="x64", format=fmt)
    return s


def _double(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


def test_win64_positional_registers_and_shadow_space():
    import unicorn.x86_const as C

    s = _session("pe")
    uc = FakeUc()
    s._setup_x64_args(uc, 0x140001000, s._parse_args([1, 2.5, 3, 4.5, 5]))
    assert uc.regs[C.UC_X86_REG_RCX] == 1
    assert _double(uc.regs[C.UC_X86_REG_XMM1]) == 2.5
    assert uc.regs[C.UC_X86_REG_R8] == 3
    assert _double(uc.regs[C.UC_X86_REG_XMM3]) == 4.5
    rsp = uc.regs[C.UC_X86_REG_RSP]
    assert rsp % 16 == 8
    assert struct.unpack("<Q", uc.read(rsp, 8))[0] == SENTINEL
    # 32-byte shadow space, then the fifth argument.
    assert uc.read(rsp + 8, 32) == b"\x00" * 32
    assert struct.unpack("<Q", uc.read(rsp + 40, 8))[0] == 5
    assert uc.regs[C.UC_X86_REG_RIP] == 0x140001000


def test_win64_stack_arguments_after_shadow_space():
    import unicorn.x86_const as C

    s = _session("pe")
    uc = FakeUc()
    s._setup_x64_args(uc, 0x1000, s._parse_args([1, 2, 3, 4, 5, 6]))
    rsp = uc.regs[C.UC_X86_REG_RSP]
    assert struct.unpack("<Q", uc.read(rsp + 40, 8))[0] == 5
    assert struct.unpack("<Q", uc.read(rsp + 48, 8))[0] == 6


def test_sysv_independent_register_classes():
    import unicorn.x86_const as C

    s = _session("elf")
    uc = FakeUc()
    s._setup_x64_args(uc, 0x401000, s._parse_args([1, 2.5, 3, 4.5, 5, 6, 7, 8]))
    assert uc.regs[C.UC_X86_REG_RDI] == 1
    assert uc.regs[C.UC_X86_REG_RSI] == 3
    assert uc.regs[C.UC_X86_REG_RDX] == 5
    assert uc.regs[C.UC_X86_REG_RCX] == 6
    assert uc.regs[C.UC_X86_REG_R8] == 7
    assert uc.regs[C.UC_X86_REG_R9] == 8
    assert _double(uc.regs[C.UC_X86_REG_XMM0]) == 2.5
    assert _double(uc.regs[C.UC_X86_REG_XMM1]) == 4.5
    # No Microsoft shadow space on SysV: the return address is immediately
    # followed by the stack arguments.
    rsp = uc.regs[C.UC_X86_REG_RSP]
    assert struct.unpack("<Q", uc.read(rsp + 8, 8))[0] == 0


def test_calling_convention_detection():
    assert _session("pe").calling_convention() == "win64"
    assert _session("elf").calling_convention() == "sysv"
