# sigmaker

Fast, standalone, agent-friendly CLI signature generator for binaries, based on [SigMakerEx](https://github.com/kweatherman/sigmakerex) by Kevin Weatherman.

Written in [Blood](https://github.com/anomalyco/blood). `sigmaker.exe` is a single 1.5 MB Windows x64 executable that needs neither IDA Pro nor the MSVC runtime DLLs.

## Features

- **SigMakerEx semantics** (no IDA required):
  - **Function** (`func`): `entry` (shortest byte-granular entry-point sig), `minimal` (shortest, fewest-wildcard instruction-aligned sig anywhere in the function body, with exact `offset`), or `full` (first-chunk function body), with automatic cross-reference fallback when a function isn't unique or exceeds `--max-entry-bytes`.
  - **At address** (`addr`): shortest unique instruction-aligned signature starting at an exact address (inside or outside a function).
  - **From address range** (`range`): masked signature for `[start, end)` without requiring uniqueness (optional `--check-unique` and `--no-trim`).
  - **Direct xref** (`xref`): generate a unique caller/reference signature pointing to a target address (with `disp_offset`, `insn_len`, and `sig_insn_offset` metadata for direct runtime resolution). Optional `--xref-backward` (for tail calls / short caller tails) and `--xref-lea` (RIP-relative `lea`). On x64, targets outside executable sections (globals, IAT slots) match any RIP-relative operand (`mov`, `cmp`, `call [rip+x]`, ...), reported as `lea_rip` or `mem_rip`.
  - **Scan** (`scan`): search for one or more IDA-style (`48 89 ?? 57` / `48 89 ? 57`) or `code:\x48\x89\xCC|xx?` signatures, with optional `--offset` and `--resolve-xref`.
  - **Output styles**: `ida` (`??`), `ida-short` (`?`), `code` (`"\x..", "xx?x"` with `--code-wildcard`, default `0xCC`), and `inline` (`const BYTE name[]={...};` with `--mask-byte`, default `0xAE`). Always includes `ida` alongside the selected style in JSON.
  - **Operand masking** (`--mask-mode`):
    - `ex` (default): SigMakerEx rules at the exact operand offsets (keeps immediates like `sub esp, 0x90`, stack/struct displacements, and jumps within the same contiguous chunk of a function; wildcards calls, other jumps, RIP-relative operands, in-image absolute memory/immediates, and PE `.reloc` entries; handles high-bit kernel bases like `0xFFFFF800...` and ignores `fs:`/`gs:` offsets). Goes beyond SigMakerEx in two cases that break between builds: jumps to a function's detached cold chunks, and x64 `[__ImageBase + index + rva]` table accesses.
    - `compat`: SigMakerEx `offb..end` wildcarding on filtered instructions, keeping every intra-function jump.
    - `aggressive`: like `ex`, plus wildcards all 32-bit register-relative displacements.
    - `none`: exact raw bytes (no wildcarding).
- **Binary support**: PE32/PE32+ (with `.pdata` + `UNW_FLAG_CHAININFO` resolution, `.reloc`, exports skipping forwarders, COFF symbols, and `--mapped` for raw memory dumps), ELF32/ELF64 (falls back to program headers when section headers are stripped), Mach-O 32/64, and `--raw` (`--arch x64|x86`). Heuristic CFG-aware fallback discovers x64 leaf functions and x86/raw functions without metadata.
- **Agent-first interface**:
  - Deterministic compact JSON on stdout by default (`--pretty`, `-o jsonl`, `-o text`, `-o raw`), with 64-bit addresses serialized as `"0x..."` hex strings (no JS/JSON float precision loss).
  - Flexible targets: VA (`0x140001000`), RVA (`rva:0x1000` / `+0x1000`), file offset (`off:0x400`), symbol (`NtCreateFile`, `sym:Foo+0x10`), explicit size (`0x140001000:0x80`), or labeled (`my_fn=rva:0x1000`).
  - `batch`: mix `func`, `addr`, `range`, `xref`, and `scan` JSONL jobs in one invocation, loading/indexing once and executing in parallel.
  - `serve`: persistent NDJSON stdin/stdout server (supports single requests plus nested parallel `{"op":"batch","jobs":[...]}` lines). Request `id`s may be strings or numbers and come back unchanged, also on errors. A malformed line only fails that line.
  - Target, pattern and batch files may be UTF-8 (with or without BOM) or UTF-16LE, so Windows PowerShell redirection works.
  - Diagnostics go strictly to `stderr` (`-v/--verbose`).
  - Exit codes: `0` = all succeeded, `1` = partial/query failure (valid JSON still written to stdout), `2` = fatal CLI/IO/parse error (JSON error on stderr, or usage text for invalid arguments).

## Performance

- **Single-pass search**: every collision tells how many bytes it shares with the target, so the candidate jumps straight past it and positions already walked are never revisited. The same routine answers `entry`, `minimal`, `addr` and `xref`, pruned by the best `(size, wildcards)` so far (checking upper bounds first, with an early zero-wildcard pass for `minimal`), and functions are only decoded as far as the search gets.
- **Block filter & multi-pattern scan** (`--index auto|on|off`): a Bloom-style table of 3-byte grams per 1 KB block (2 KB for large one-shot runs, 0.25–0.5 bytes per input byte), built in parallel. It skips blocks that can't match; the rest go through a SIMD scan anchored on the pattern's rarest bytes. One-shot multi-pattern `scan` batches fuse into a single strided pass without building the block filter.
- **Xrefs**: one SIMD pass over executable sections for all targets of a batch, with instruction boundaries verified lazily. `serve` mode builds a persistent xref index on first use so repeated xref queries don't rescan `.text`.
- **Lazy loading**: files are memory-mapped, not copied. PE `.reloc` page blocks and clean `.pdata` tables are queried lazily rather than expanding all relocations and function chunks up front.

Measured on Windows 11 (Intel Core i9-13900K, `build.ps1`'s default build, `--scope all`, warm OS page cache, medians):

| Binary | Size | Workload | Total (internal) | Query only |
|---|---:|---|---:|---:|
| `ntdll.dll` (PE64) | 2.46 MB | All 1,924 exports (`entry`) | 3.6 ms | 1.6 ms |
| `ntdll.dll` (PE64) | 2.46 MB | All 1,924 exports (`minimal`) | 4.5 ms | 2.3 ms |
| `SysWOW64\ntdll.dll` (PE32) | 1.78 MB | All 1,940 exports (`entry`) | 3.7 ms | 2.1 ms |
| `ntoskrnl.exe` (PE64) | 12.54 MB | 100 funcs (`entry`) | 5.4 ms | 1.3 ms |
| `ntoskrnl.exe` (PE64) | 12.54 MB | 500 funcs (`minimal`) | 7.0 ms | 2.8 ms |
| `ntoskrnl.exe` (PE64) | 12.54 MB | 1,000 funcs (`entry`) | 6.3 ms | 2.3 ms |
| `clang.exe` (PE64, 104k funcs) | 104.47 MB | 1 func (`entry`, unindexed) | 9.2 ms | 8.1 ms |
| `clang.exe` (PE64, 104k funcs) | 104.47 MB | 100 funcs (`entry`, indexed) | 20.4 ms | 5.9 ms |
| `clang.exe` (PE64, 104k funcs) | 104.47 MB | 1,000 funcs (`entry`, indexed) | 26.7 ms | 12.3 ms |
| `clang.exe` (PE64, 104k funcs) | 104.47 MB | 100 funcs (`minimal`) | 24.8 ms | 10.8 ms |
| `clang.exe` (`serve` mode) | 104.47 MB | 100 funcs (`entry`, pre-indexed) | — | 1.5 ms |
| `clang.exe` (`serve` mode) | 104.47 MB | 1,000 funcs (`entry`, pre-indexed) | — | 5.3 ms |
| `clang.exe` (`serve` mode) | 104.47 MB | 100 funcs (`minimal`, pre-indexed) | — | 3.5 ms |
| `clang.exe` (`serve` mode) | 104.47 MB | 100 xrefs (pre-indexed) | — | 2.5 ms |

Signature survival across a servicing update (Windows 11 26100.9974 → 26100.10248), all exports, generated on the older build and resolved on the newer one:

| Binary | `entry` | `minimal` |
|---|---:|---:|
| `ntdll.dll` | 99.6% | 99.5% |
| `KernelBase.dll` | 99.7% | 99.4% |
| `ntoskrnl.exe` | 99.3% | 99.2% |

## Usage

```bash
# Single or multiple function signatures (default: JSON, entry criteria, --scope all)
sigmaker func app.exe 0x140012340 rva:0x24500 MyExport --pretty

# Just the raw signature string(s)
sigmaker -o raw func app.exe 0x140012340

# Minimal body signature with offset, or capped entry-point with xref fallback
sigmaker func app.exe 0x140012340 -c minimal
sigmaker func app.exe 0x140012340 --max-entry-bytes 16 --max-scan-refs 64

# All exported functions, or targets from a file / stdin
sigmaker func ntdll.dll --all-exports -o jsonl
sigmaker func app.exe -f targets.txt

# Alternate output styles (SigMakerEx compatible)
sigmaker func app.exe 0x140012340 -s ida-short
sigmaker func app.exe 0x140012340 -s code
sigmaker func app.exe 0x140012340 -s inline --mask-byte 0xAE
sigmaker func app.exe 0x140012340 --all-formats

# Exact address, range, xref, and scan
sigmaker addr app.exe 0x140012355
sigmaker range app.exe 0x140012340:0x20 --check-unique
sigmaker xref app.exe 0x140012340 --xref-backward --xref-lea
sigmaker scan app.exe "48 89 5C 24 ?? 57" --resolve-xref

# Raw memory dump / raw shellcode blob / section scope
sigmaker --mapped --image-base 0x7FF710000000 func dump.bin rva:0x1000
sigmaker --raw --arch x64 --image-base 0x140000000 func code.bin 0x140000000
sigmaker --scope exec func app.exe -f targets.txt

# Mixed batch over stdin (JSONL)
printf '{"id":"f1","op":"func","target":"NtCreateFile"}\n{"id":"s1","op":"scan","pattern":"4C 8B D1 B8 55 00"}\n' \
  | sigmaker batch ntdll.dll -i -

# Persistent NDJSON server (loads & indexes binary once)
sigmaker serve app.exe --ready
# -> {"ready":true,...}
# <- {"id":"1","op":"func","target":"0x140012340"}
# <- {"id":"2","op":"batch","jobs":[{"op":"func","target":"rva:0x1000"},{"op":"addr","target":"rva:0x2000"}]}
# <- {"op":"info"}
# <- {"op":"quit"}

# Binary info & function listing
sigmaker info app.exe --pretty
sigmaker funcs app.exe --named-only --filter Create --limit 50
```

## Resolving Generated Signatures

- **`kind == "function"`**: target function is at `match_va - offset` (`offset == 0` for `entry` and `full`).
- **`kind == "function_xref"` or `"xref"`**: the branch/`lea` instruction is at `insn_va = match_va + xref.sig_insn_offset`, and the target VA is `insn_va + xref.insn_len + *(int32_t*)(insn_va + xref.disp_offset)`.

## Building

Needs [Blood](https://github.com/anomalyco/blood) 0.0.26, Clang 16 or newer and the MSVC build tools with a Windows SDK.

```powershell
./build.ps1    # writes sigmaker.exe next to the sources
blood test
```

The build runs on any x86-64 CPU. Set `$env:BLOOD_CPU = 'native'` first for one tuned to your own, which cuts most query times by 10 to 25%. The `avx2` field in the output says what the CPU supports, not what the build uses.

`x86_table.blood` holds the instruction decoder's tables. It's generated by the small Rust program in `tools/x86table`, which asks [iced-x86](https://github.com/icedland/iced) about every opcode:

```bash
cd tools/x86table
cargo run --release > ../../x86_table.blood
```

## License

MIT — see [LICENSE](LICENSE). Based on [SigMakerEx](https://github.com/kweatherman/sigmakerex) (MIT, Kevin Weatherman). The decoder tables come from [iced-x86](https://github.com/icedland/iced) (MIT).
