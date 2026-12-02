# AI Usage Guide for emu-mcp

This file tells an AI agent how to choose and use `emu-mcp`, how to interpret results, and where the safety boundaries are. This repository is a **function-level native binary emulator**; it is not an APK analyzer, crash-dump reader, Java/Kotlin analyzer, or PE patcher.

## 1. Mission

`emu-mcp` emulates one function at a time from an authorized ELF, PE, or Mach-O binary using Unicorn. Use it to inspect return values, registers, instruction traces, and memory changes under controlled inputs.

It is not a complete operating-system or process runtime. It does not provide real syscalls, filesystem access, network access, GPU access, Android framework behavior, or host-process access. Unmapped or unsupported calls do not become real library calls; emulation stops and returns a stop reason.

## 2. Decide whether emu-mcp is appropriate

- Use `emu-mcp` for a native ELF, PE, or Mach-O binary when the question concerns one function’s behavior.
- Use `henry-mcp` for APK package metadata, SDK levels, permissions, activities, or ABI compatibility. Do not give an APK directly to emu-mcp.
- If the user provides an extracted native Android `.so` and wants to emulate a function, first use Henry or Forge to verify the library and ABI, then use emu-mcp with only the `.so`.
- Use `crash-mcp` for ELF core files or Windows minidumps.
- Use `patchlens` for comparing two PE x64 builds or checking AOB/export signatures.
- Use `forge-mcp` for APK unpacking/repacking, smali, resources, or workspace mutation.

If a file starts with ZIP magic (`PK`), do not attempt to load it as a native binary. A LIEF parse error from `emu_load` is the expected safe result.

## 3. Safe startup workflow

1. Check that the user owns or is authorized to analyze the file.
2. Do not execute the file. Use only the mapped segments and controlled emulation.
3. Record the path, format, architecture, and analysis goal.
4. Call `emu_load(path, arch=None)`.
5. Verify the reported format, architecture, ABI, segment count, and symbol count.
6. If the function address is unknown, obtain it from symbols, exports, user-provided evidence, or another static analyzer. Do not guess an address.
7. Provide memory inputs with `mem_inputs` when required and document pointer/endian assumptions.
8. Start with a small `max_insns` and short `timeout_ms` smoke test. Increase limits only after the first run is understood.
9. Use `emu_trace` as evidence and `emu_read_mem` to inspect relevant memory changes.
10. Use `emu_reset` between independent experiments so previous hooks, registers, and memory cannot affect the result.

## 4. Tool rules

### `emu_load`

Loads a binary into the session. Use `arch` only when auto-detection is insufficient: `x86`, `x64`, `arm`, or `arm64`. If loading fails, changing the extension is not a fix; report the actual format error.

### `emu_run`

Emulates one function using `func_addr`, `args`, `mem_inputs`, `max_insns`, and `timeout_ms`. Treat `stop_reason` as essential evidence. Distinguish completion, unmapped calls, invalid memory, and timeout; do not report a return value as reliable when execution did not complete.

### `emu_trace`

Shows executed addresses and memory read/write counts. Paginate large traces with `limit` and `offset`. A trace is an observed emulation path, not a guarantee of runtime behavior.

### `emu_read_mem` and `emu_write_mem`

These operate on session memory only. `emu_write_mem` mutates state; do not use it unless the experiment requires it. Check that the address is mapped and report the written bytes. Do not treat an ASCII rendering as binary evidence.

### `emu_hook_call`

Use this only to stub a known external/helper call. State the address, fixed return value, hook name, and reason. A hooked result is valid only under the stated stub assumption and must not be presented as a real library execution.

### `emu_reset`

Call it before loading another binary or starting an independent experiment. Confirm that hooks, registers, memory, and session state are no longer inherited from the prior run.

## 5. Interpretation

`return_value` is valid only for the selected calling convention and supplied arguments. `instruction_count` is not a performance measurement. If execution stops at an unmapped call, host dependency, or syscall, describe it as an emulator boundary rather than automatically calling it an application bug.

emu-mcp cannot prove that a native function works on Android. Use Henry for APK ABI/JNI/package compatibility and Forge for native-library or patch workflows.

## 6. Safety boundaries

- Do not assist with anti-cheat bypass, DRM removal, online-game cheating, or unauthorized binary manipulation.
- Do not use `emu_write_mem`, persist file changes, or generate patch scripts unless explicitly requested and authorized.
- Never assume host syscalls, network, or filesystem calls will work.
- Do not increase instruction, timeout, argument, or memory limits without a reason.
- Label every result as a static/emulated observation, not as confirmed runtime behavior.

## 7. Troubleshooting

- **LIEF cannot parse the file:** it may be an APK/ZIP, core dump, unsupported format, or corrupt file. Route it to Henry, Forge, or Crash as appropriate.
- **Architecture mismatch:** do not randomly change `arch`; verify the header and native ABI.
- **Unmapped memory:** inspect the last successful trace address and check segment mapping or missing `mem_inputs`.
- **Timeout:** inspect for loops or external calls before increasing limits.
- **State contamination:** call `emu_reset`, then `emu_load`, and rerun from a clean session.

## 8. Tests and quality checks

After code changes, run:

```bash
pytest -q
ruff check src tests
mypy src
```

When changing the MCP protocol, also run the MCP and session tests. For every bug fix, write a regression test that fails before the fix. Do not replace normal fixtures with user files unless explicitly requested.

## 9. Report format

Include the input path, format, architecture, tool calls, arguments, stop reason, instruction count, important trace addresses, and limitations. State when a result depends on a hook or synthetic memory input. Never describe an incomplete emulation as successful.
