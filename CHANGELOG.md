# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Validate binary architecture overrides.
- Validate emulated memory address bounds.
- Recognize the Thumb return sentinel.
- Account for per-slot stack alignment in AAPCS argument setup.
- Demo: move emulator import after path setup to clear E402.

### Changed
- MCP smoke test runner uses the active Python environment; documentation
  and AI skill guide updates.

## [0.1.1] - 2026-11-30

### Fixed
- Reject negative `func_addr` values instead of silently masking them into the
  address space.
- Enforce upper bounds for `max_insns` (10,000,000) and `timeout_ms`
  (60,000 ms); previously only the minimum was checked, so a single tool call
  could run effectively unbounded.
- Cap the number of emulated arguments at 64.
- Cap `emu_trace` `limit` at 10,000 addresses per page.
- Document the limits in the README and tool table.
- Work around a Unicorn 2.x bug in VEX-encoded (AVX) 3-operand FP
  instructions, which previously returned wrong results for binaries built
  with modern GCC (Ubuntu 26.04 / GCC 15). The emulator now skips and
  computes these instructions itself.

### Added
- Microsoft x64 calling convention for PE binaries: positional
  rcx/rdx/r8/r9 and xmm0..xmm3 arguments, 32-byte shadow space, and the
  correct stack layout. ELF/Mach-O x64 keeps System V.
- `emu_load` reports the selected convention in the new `abi` field.

### Tests
- Added `tests/test_limits.py` covering emulator-level and MCP-level boundary
  validation.
- Added `tests/test_win64_abi.py` covering SysV vs Win64 register assignment,
  shadow space and stack arguments. Suite is now 48 tests (was 39).

### CI
- Install the i686, ARM and AArch64 cross compilers so the ABI tests run on
  Linux instead of being skipped.

## [0.1.0] - 2026-11-14

### Added
- Initial release of emu-mcp MCP server for isolated function emulation with Unicorn
- 7 MCP tools: `emu_load`, `emu_run`, `emu_trace`, `emu_read_mem`, `emu_write_mem`, `emu_hook_call`, `emu_reset`
- ELF / PE / Mach-O binary parsing with LIEF, auto-detect architecture (x86, x64, arm, arm64)
- Calling convention support: cdecl (x86), System V AMD64 (x64), AAPCS (ARM), AAPCS64 (ARM64)
- Memory pre-write/read, register inspection, instruction tracing with pagination
- libc/API call stubbing (hooks) for unknown calls
- Hard limits on instruction count and wall-clock time
- Stack alignment (RSP 8 mod 16 for x64, SP 8 mod 8 for ARM64)
- Floating-point (XMM) argument and return-value stub support
- Cross-platform support (Windows/Linux) via `platform_utils.py`
- Comprehensive test suite (39 tests passing): recursion, function pointers, stack args, structs, nested calls, libc hooks, XMM registers, error cases
- CI pipeline (GitHub Actions: ubuntu-latest + windows-latest, Python 3.10/3.11/3.12)

### Security
- No syscalls, filesystem, or network emulated
- Unknown calls stop execution and report address
- Instruction count and wall-clock timeouts prevent runaway emulation
- Memory isolated per session; `emu_reset` clears state

[Unreleased]: https://github.com/RivaExits0/emu-mcp/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/RivaExits0/emu-mcp/releases/tag/v0.1.1
[0.1.0]: https://github.com/RivaExits0/emu-mcp/releases/tag/v0.1.0