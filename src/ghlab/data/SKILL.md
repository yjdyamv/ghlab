---
name: ghlab
description: Reverse-engineer binaries with a warm headless Ghidra (import, list/decompile functions, batch decompile with server-side grep, xrefs, call graphs, strings). Use when analysing PE/ELF/Mach-O binaries, finding CVE-relevant code paths, or naming/decompiling functions.
---

# ghlab — warm Ghidra for reverse engineering

`ghlab` runs Ghidra 12.x headless as a **persistent daemon** and exposes 54 JSON commands (`mcp` serves 46 of them as MCP tools, 38 shown by default — write tools need `GHLAB_MCP_WRITE=1`, `GHLAB_MCP_PROFILE=core` trims to 8).
Analysis is saved in a Ghidra project, so restarts never re-run auto-analysis.

Binary: `~/re/.venv/Scripts/ghlab.exe` (POSIX: `~/re/.venv/bin/ghlab`).
Requires env `GHIDRA_INSTALL_DIR` (e.g. `C:\ghidra_12.2_PUBLIC`).
Full docs: the `README.md` next to the installed `ghlab` package (or the project repo).
Ghidra project data (analysis results) lives under the configured `--project-dir`, independent
of where the ghlab *code* sits.

## Start / health

```bash
ghlab status                       # is it up? (also lists every command + params)
ghlab start --wait 150             # cold JVM boot ~30-45s, detached, log ~/re/logs/ghlab.log
ghlab stop
```

Never launch a second daemon: the port refuses double-binding on purpose. If a query
returns stale behaviour after you edited `src/ghlab/session.py`, `ghlab stop && ghlab start`.

## First contact with a binary

```bash
ghlab import /path/to/sample.exe   # ~75s, once; project persists
ghlab info sample.exe              # language, base, md5, function count
ghlab functions sample.exe -m 'main|WinMain|WndProc' -n 20
ghlab strings sample.exe -q http -n 50
```

## Resuming work (journal / overview / audit)

You do not have to remember what you did: `ghlab overview` is one line per program
(size, notes, failing claims, last change) and `ghlab journal --binary X` is the
mutation log (rename/patch/note/types/pdb...). After a re-analysis or a patch run
`ghlab audit` - it recomputes every stored claim in the project and lists the ones
that no longer hold. Retract a wrong finding with `ghlab note BIN x --delete ID`.

## Always start with digest

```bash
ghlab digest sample.exe            # whole picture in ~450 tokens: entry chain, risk-grouped
                                   # imports, API combos, string classes, call-graph hubs, size spread
ghlab find sample.exe -i RegSetValue -s '\.exe'   # narrow candidates by structure, not by name
ghlab find sample.exe -i VirtualAlloc -c 'memcpy|CreateThread' --any -n 10
```
`digest` is one call instead of five; `find` answers "where would this behaviour live" and
returns candidate functions with the reason they matched. Then decompile only those.

## The token-efficient workflow (important)

Do **not** dump whole functions into context. Let the daemon filter:

```bash
# decompile every matching function, return only lines that matter
ghlab decompile sample.exe -m 'FUN_' -g 'CreateFile|RegOpenKey|socket|VirtualAlloc' -n 60
# then read the one function that looks interesting
ghlab decompile sample.exe -t FUN_140001850 --max-lines 80
ghlab decompile sample.exe -t FUN_140001850 --callees --callers
```

Guidance:
- `-g` (server-side grep) returns `{line, text}` hits only — cheap; start wide, narrow later.
- `-m` selects targets by function-name regex; `-t NAME|0xADDR` for explicit ones.
- `--max-lines` truncates long bodies; `--code` forces full source even with `-g`.
- `ghlab graph BIN TARGET -d 2` (callees) or `--direction called` (callers) for reachability.
- `ghlab xrefs BIN NAME` answers "who calls/uses this".
- Add `--json` (before or after the subcommand) for machine-readable output.

## More than one project

One MCP entry serves every configured Ghidra project. Call `ghlab_projects` first when
you do not know where a binary lives; otherwise just name the binary and the router
picks the daemon. `project=<name>` forces one, `diff` needs both files in one project,
and `binaries`/`overview` are merged across all of them (each row carries `project`).
`ghlab setup --discover [DIR]` adopts every existing Ghidra project it finds (a folder
with `NAME.gpr` + `NAME.rep/`) and picks free ports for them -- GUI- or
`analyzeHeadless`-made projects open as-is, analysis included, nothing is re-analysed.
`ghlab setup --add-project NAME --add-port N --project-dir DIR --project-name NAME`
registers one by hand; `ghlab projects` shows what each one holds.

## First run on a new machine

`ghlab doctor` checks Ghidra, the JDK, pyghidra/jpype, offline wheels, the daemon and the
project folder, and prints the fix for whatever fails. `ghlab setup --ghidra <dir>
--project-dir <dir> --project-name <name> --port <n>` writes `~/.ghlab/config.json`
(and prints ready-to-paste MCP configs), so no environment variables are needed after that.

## Running a function without a debugger (emulate)

`emulate` runs the function on Ghidra's P-code emulator in its own memory: nothing is written
back to the project, so it is safe and cheap (first query after boot costs ~2.5s, then ~50ms).

```bash
ghlab emulate sample.exe __security_check_cookie --arg 1
ghlab emulate sample.exe decrypt_string --arg 1 --buffer 128 --dump 0x140038600:64
ghlab emulate sample.exe FUN_140007e1c --arg 1 --arg '"hello"' --ms 8000 --max-insns 50000
# the function calls a getter you cannot build? replace the call, keep the arithmetic:
ghlab emulate sample.exe line_height --arg 0   --stub 'FUN_get[arg2=0xe000000b]=120' --stub 'FUN_get[arg2=0xe000001b]=2'
```

- Args follow the Windows x64 convention and may be `123`, `0x40`, `"text"` (bytes placed in
  scratch memory), `L"wide"`, `null`, or `*symbol` (read the 8-byte value at that global).
  Up to 4 go in RCX/RDX/R8/R9; the rest are pushed onto a synthetic stack.
- `--buffer SIZE` reserves a zeroed output buffer and prints it after the run; pass its
  address (shown in the output) as an arg when the function writes a result there.
- Output: return value, changed memory ranges outside the scratch block, stop reason
  (`returned` / `timeout` / `fault` / `max-insns`) and the fault site.
- CRT helpers (memset/memcpy/strlen/strcpy/strcat/strcmp/atoi/…) are answered in Python, so
  string-decryption and config-parsing loops usually complete. Every other import returns 0 —
  a fault right after such a call means the code branched on a fake result, not that the
  function is broken. Raise `--ms`/`--max-insns` for longer loops.

## Comparing two builds (diff)

`diff A B` matches functions by string+import signature, entry offset, name, then fuzzy
similarity, so the two builds need not be address-aligned. For a function listed under
`changed`, pass `--detail 1..N` to get an instruction-level unified diff (absolute
addresses normalised to `ADDR`), which shows the injected or removed calls directly.

```bash
ghlab diff old.exe new.exe                # what changed between two builds
ghlab diff old.exe new.exe -m 'decrypt|auth' -n 10
ghlab diff old.exe new.exe --semantic      # whole-binary: new imports (risk-grouped), strings, constants
```

Output: section hashes, then per-function verdicts — `matched by` tells you *why* two
functions were considered the same (`signature` = identical (strings, imports) set,
`address` = same layout, `name` = same symbol, `similarity` = score). Each changed pair shows
size/insn/block deltas plus the strings, imports and constants that appeared or vanished.

Use it for "what did this patch change" (patched sample vs original: the changed function is
usually the vulnerability fix), for version drift, and to confirm two samples are the same
family. `ghlab diff BIN BIN` is a cheap self-check (everything must be identical).

## Naming things (rename, comment)

```bash
ghlab rename sample.exe FUN_140001850 decrypt_config
ghlab set-var sample.exe decrypt_config local_18 key      # rename a decompiler local/param
ghlab comment sample.exe decrypt_config 'AES-256-CBC, key @ 0x140030010' --type pre
```

`set-var` reaches variables `rename` cannot: `local_18`, `param_1` and other decompiler
locals are not listing symbols. It writes them into the program DB via
`HighFunctionDBUtil.updateDBVariable`, every use follows, and the cache is purged so the next
decompile shows the new name.

`--type` accepts plate (default), pre, post, eol, repeatable; `decompiler` maps to pre
(Ghidra 12 dropped the DECOMPILER comment type).

Both write into the Ghidra project and persist immediately (`project.save(program)` — plain
`program.save()` is broken in Ghidra 12.2 after `openProgram` leaves a transaction open).
Ghidra GUI can open the same project at `~/re/proj` if a human wants to look.

## Writing back (types, patches, bookmarks)

```bash
ghlab set-type sample.exe FUN_140001850 'int decrypt(char *buf, unsigned len)'   # the name wins
ghlab set-type sample.exe 0x140030010 'char[32]'          # create data of that type
ghlab patch sample.exe 0x1400019c0 --nop 5 --expect e8 3b  # only if those bytes match
ghlab bookmark sample.exe --target decrypt --category crypto --text 'AES key schedule'
```

Patches are real (project on disk), so capture the original bytes first (`ghlab bytes`) and
record a `note` explaining why. `--expect` must describe the same range you write.

## Making findings durable

```bash
ghlab note sample.exe 'config decrypts to JSON with C2 host' --at decrypt --tag c2
ghlab notes sample.exe --tag c2
ghlab report sample.exe > sample.md      # digest + hubs + findings, paste-ready
```

Notes live in `<project>/.ghlab/notes/<binary>.json` (survives project reload, greppable) and
are mirrored as Ghidra bookmarks so a human in the GUI sees the same thing.

### Attach claims, then verify them

A note that says "this writes the autosave key" is a guess forever. A note with claims
is a **checkable assertion** - verified when written, re-checkable at any time:

```bash
ghlab note sample.exe 'persistence writer' --at FUN_14001e02c --tag persistence \
  -a 'string=Software.Microsoft' -a 'import=RegCreateKeyW' -a 'size>=200'
ghlab verify sample.exe          # PASS / FAIL / UNKNOWN per claim
```

Claim kinds: `const=0x41` (signed/32/16-bit views all tried), `string=REGEX`,
`import=REGEX`, `calls=REGEX`, `size>=N` (also `=`/`<=`/`>`/`<`), `bytes=AABB??CC`
(at the note address), `symbol=REGEX`, `name=REGEX`.

Rule of thumb: **every note that mattered should carry at least one claim**, and run
`ghlab verify` before you write a report or hand work to a human. A FAIL means the
function changed under you (patch/rename) or the claim was never true - both matter.

## Offsets are not facts (offsets)

The same offset means different things on different objects. `ghlab_offsets {binary, target}` walks the
decompiler's p-code and reports, for every `[base+disp]`, which parameter or local the base is:

```
param_1 (param)   0x128 x1   0x12c x1
param_2 (param)   0x40 x1
```

Always write the object with the offset (`doc+0x128`), never the offset alone.

## Struct offsets without types (scan)

Struct copies are *ordered* windows: `--sequence --window 24` with `0x8,0x10,0x18` prints the whole run, which is what a field-by-field copy looks like. One full-library pass costs ~50s for 6.5M instructions; scope it with `--range`/`--func` first.

Several offsets as a comma list (`0x168,0x170,0x178`) keep only functions that touch all of them -- the only way a single offset survives 30 MB of code.

When you have a struct layout from somewhere else (a decompiler, a reversed
config parser, a header) and need its consumers:
`ghlab scan BIN 0x54 --op '^(MOVSS|MULSS|ADDSS|COMISS)'` — displacement search over
the code section, filtered by mnemonic, with the owning function per hit. Stack
locals are excluded by default (`--stack` keeps them); `--func`/`--range` narrow it.
A float field's read is often in an XMM operand, so decompiled-text grep misses it.

When the question is "who *stores* the constant N at +0xNN" — the case where the
pseudo-code hides a write behind aliases — filter on the operands instead:
`ghlab scan BIN 0x44 --writes --imm 4` (`--imm 0..5` accepts a range). `--writes`
keeps only instructions whose destination carries the offset; `--imm` keeps only
instructions whose last operand is that immediate. If both come back empty, that is
real evidence: no instruction in this function stores an immediate there, so the
value arrives through a register or a call.

## Structs: infer, install, read back

```bash
ghlab struct sample.exe FUN_14000228c --base param_2   # infer a layout from field accesses
ghlab struct sample.exe FUN_14000228c --base param_2 --name Ctx_t   --fields '0x8=count:int,0x10=next:Ctx_t *' --create   # install it into the project
ghlab structs sample.exe -q Ctx_t                        # read back offset/name/type/size
```

`--fields` names fields and (optionally) overrides their type in one pass; gaps become
padding so offsets survive. `structs` is the inverse of `--create` — use it to confirm the
installed layout instead of re-inferring. A wrong `--base` gives an absurd size; the create
step refuses it and tells you to narrow with `--base`/`--offset`.

## Grep the whole program at once (search)

```bash
ghlab search sample.exe 'VirtualAlloc|memcpy' --context 1
```

Decompiles every function once (cached on disk, same cache as `decompile`), then greps the
saved source — a second search is a directory grep (~40x faster than the first). Each hit
carries its owning function + address, so you get names, not line numbers.

## Let the index do the scanning (index)

`find`, `diff`, `similar` and `campaign` read a per-binary fact index
(`<project>/.ghlab/index/<binary>.json`) instead of rescanning: `find` ~0.16s, `diff`
~0.8s. It rebuilds automatically when the program changes (md5 or modification number);
`ghlab index BIN --refresh` forces it, `ghlab index BIN` reports state. Notes do not
invalidate it - only real program edits do.

## Analyzing only what you touched (analyze)

`ghlab import X --no-analyze` registers the program in seconds; `ghlab analyze X --addr ADDR`
disassembles and creates a function at that address in ~2s. `--full` re-runs the whole
auto-analysis (notepad: 163s) - only use it when you suspect the import analysis missed
something.

## Both directions of a call chain (slice)

`ghlab slice BIN <import>` walks *callers* to find what has to run for an API to be
called. `ghlab slice BIN <func> --forward` walks *callees* and lists the imports that
function can reach, with the path - use it right after `find` to turn "candidate" into
"this is what it does". `ghlab family BIN` then reports the whole family: per-sample
size/hubs/notes plus shared imports and strings.

## Breaking a blob (decrypt)

When you hit ciphertext, do not hand-guess keys: `ghlab decrypt --hex <bytes>` (or
`--addr/--len` to read it from program memory) tries single-byte xor/add/sub, rol/ror,
utf-16le and base64, drops anything without a 4+ letter run, and ranks what is left by
printability. Read the top candidate; if nothing passes, raise `--min-printable` down to
0.6 and widen `--len`. For code that decrypts in place, `ghlab emulate ... --seed
ADDR=HEX --buffer N` runs the real routine on your blob and reads the plaintext back.

## Cheap sweeps and focus

- `ghlab decompile - -m '^sub_' --sig` returns signatures only (no decompiler): a 476-function
  sweep costs milliseconds and a few hundred tokens.
- `ghlab use sample.exe` remembers the binary; then pass `-` instead of repeating the name:
  `ghlab digest -`, `ghlab strings - -q http --refs`.
- Typos explain themselves: an unknown command suggests the closest one, an unknown function
  lists near matches (`did you mean FUN_14001e02c?`).

## Pictures of a call tree

```bash
ghlab graph sample.exe entry -d 3 --format svg --out ~/re/graphs/entry.svg   # no graphviz needed
ghlab graph sample.exe FUN_140021ba8 -d 2 --format mermaid                 # paste into markdown
ghlab graph sample.exe entry -d 3 --format dot > entry.dot                  # if you have graphviz
```

## Drill down from a string or an API

`digest` gives counts; these give names. Both are one call instead of a xref hunt:

```bash
ghlab imports sample.exe -m '^Reg'              # caller counts + risk group per import
ghlab imports sample.exe --group inject         # anti, crypto, exec, file, inject, network, registry, ui
ghlab strings sample.exe -q 'Software\Microsoft' --refs   # which functions use this string
```

## Batch properly (map)

Never loop `ghlab decompile` over N functions - one `ghlab map` call selects, decompiles
(cached), filters server-side and returns only the hits:

```bash
# where is the autosave logic? every function that touches RegSetValueExW, grepped
ghlab map sample.exe --from 'import:RegSetValueExW' --op decompile -g 'Reg|Autosave'
#   import:RegSetValueExW -> decompile (grep: Reg|Autosave), 4/4 function(s), 15 hit(s), 2610ms
#     140021ba8 FUN_140021ba8 (1082b) 9 hit(s)
#         53: LVar6 = RegCreateKeyExW(..., L"Software\Microsoft\Notepad\Autosave", 0,

ghlab map sample.exe --from 'name:^FUN_14000' --op imports -g Reg -n 50    # no decompiler
ghlab map sample.exe --from 'string:example.com' --op calls -n 50          # who calls out
ghlab map sample.exe --from 'const=0xDEADBEEF' --op decompile -g DEADBEEF
```

Selectors: `all`, `name:RE`, `import:RE`, `calls:RE`, `string:RE`, `const:HEX`,
`addr:0x..,0x..`. Ops: `decompile`, `strings`, `imports`, `calls`, `consts`.

## Importing outside knowledge (types)

Signatures from a header dump, a PDB, or your own notes go in as a map file - one
transaction, one save, per-item failures instead of an abort:

```bash
# text form: `target = declaration` (`#` comments); .json also accepted
#   FUN_14001e194 = int reg_set_dword(HKEY h, LPCWSTR name, int value)
#   0x1400390a0   = char[8]
ghlab types sample.exe --from ~/re/maps/sample.txt --dry-run    # plan first
ghlab types sample.exe --from ~/re/maps/sample.txt
#   1 applied / 1 failed from ~/re/maps/sample.txt (project.save(program))
#     OK  14001e194 -> int reg_set_dword(HKEY h, LPCWSTR name, int value)
#     ERR 0x1400390a0: Could not create Data at address 1400390a0
```

Declarations containing `(` are applied as function prototypes (and rename the function
to the declared name); everything else goes through `CreateDataCmd`. Keep the map in the
repo: it is the cheapest way to make the next session start from a better base.

If you have the matching `.pdb`, skip the map: `ghlab pdb sample.exe --file sample.pdb`
applies symbols and types, and refuses (functions unchanged) on a GUID mismatch.

## Across programs (cross-xref, slice, similar)

```bash
ghlab cross-xref 'autosave'                        # every program, with the functions that use it
ghlab cross-xref 'example.com' --binary sample.exe # restrict to one program
ghlab slice sample.exe RegSetValueExW              # shortest caller chain back to entry
ghlab slice sample.exe CreateProcessW --code       # also show the caller's decompiled body
ghlab similar sample.exe FUN_140021ba8             # same logic in other programs, scored
```

`slice` answers "what has to run for this import to be called" without reading 800 functions;
`reaches_entry` tells you whether the chain is actually live from the entry point.
`similar` compares strings/imports/constants/size; candidates with no shared feature are capped
at 0.3, so identical-looking 29-byte stubs never score 1.00.

## Decompile cache

Decompiled bodies are cached in `<project>/.ghlab/cache` keyed by `md5 + address + prototype +
comments`. A warm lookup is ~13x faster (2.5s -> 0.19s), because the decompiler dominates the
cost. Renames and comments keep the cache warm (they are not in the key, comments are); after
`patch` use `--refresh` once, since the key intentionally ignores instruction bytes.

## Family triage across the project

`ghlab campaign` clusters every imported program by shared imports (0.6) and strings (0.4),
single linkage. Use it to see which samples belong together before spending decompiler time;
`--min-score` tightens or loosens the grouping, `--binary` restricts the set.

## Replaying a workflow

```bash
ghlab run triage.gh --set BIN=sample.exe
```

One command per line, `#` comments, `$VAR` from `--set`, `>` / `>>` redirect that step's stdout
to a file. `--keep-going` continues past failures, `--dry-run` prints the plan. Write the
sequence once, re-run it per sample instead of re-deriving it in chat.

## MCP front end

`ghlab mcp` speaks MCP over stdio and forwards to the daemon; registered in `~/.pi/agent/mcp.json`
(exposure `deferred`, so use tool_search to load `ghlab_*`). Prefer `ghlab_digest` first, then
`ghlab_find` / `ghlab_slice`, and `ghlab_note` to persist conclusions. Resources:
`ghlab://programs`, `ghlab://program/<name>/digest`, `ghlab://program/<name>/notes`.
If the client supports MCP prompts, `triage` (binary) inlines a ready digest plus the working
order, and `diff-review` (a, b) inlines the diff; both save a tool round trip.

## Raw protocol (no CLI needed)

```bash
curl -s localhost:8765/ -d '{"cmd":"decompile","binary":"sample.exe","match":"FUN_","grep":"memcpy","limit":40}'
curl -s localhost:8765/            # self-describing command table
```

Envelope: `{"ok":true,"ms":N,"result":{...}}` or `{"ok":false,"error":"...","trace":"..."}`.
Parameters are strictly validated — unknown keys are rejected with the allowed set.

## Known traps

- `binary` accepts a unique substring (`notepad` → `notepad.exe`).
- Function addresses must be absolute (`0x1400019d0`), not offsets.
- Strings come from *defined data* only; unstripped/packed samples may yield 0 hits — check `defined_data_scanned` before concluding "no strings".
- Imported symbols appear namespaced (`USER32.DLL::MessageBoxW`).
- Query latency ~0.1-2.5s; only JVM boot is slow. Avoid `ghlab stop` unless code changed.
