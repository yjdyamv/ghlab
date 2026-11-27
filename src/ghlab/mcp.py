"""A small MCP server that fronts the ghlab daemon.

Deliberately *not* one tool per Ghidra action: ten entry points that each answer a
question ("what is this binary", "what changed", "where is this called from"), plus
resources for state that is nicer to attach than to ask for. Every call is forwarded
to the warm daemon over HTTP, so the MCP process itself never starts a JVM and can be
killed/restarted by the client at will.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import sys
import threading
from collections.abc import Callable
from typing import Any, TextIO

from . import __version__, config
from . import router as routing
from .client import RemoteError

# The revision we implement; clients that ask for an older one get their own back, which
# the spec requires when the version is supported (a strict client disconnects otherwise).
PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

_BIN = {"type": "string", "description": "program name in the project (unique substring is enough)"}
_LIMIT = {"type": "integer", "minimum": 1, "description": "max results"}
_TARGET = {"type": "string", "description": "function name or 0x address"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "ghlab_digest",
        "description": (
            "One-shot triage of a binary (~450 tokens): entry chain, imports grouped by risk "
            "(inject/exec/network/file/registry/crypto/anti), capability combos, string clusters, "
            "call-graph hubs and size distribution. Call this before any other analysis step."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"binary": _BIN, "top": _LIMIT, "strings": _LIMIT},
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_find",
        "description": (
            "Locate candidate functions by structure instead of by name: who imports these APIs, "
            "who references these strings, who calls these functions. All given conditions must "
            "hold unless `any` is true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "import": {"type": "array", "items": {"type": "string"}},
                "string": {"type": "array", "items": {"type": "string"}},
                "calls": {"type": "array", "items": {"type": "string"}},
                "any": {"type": "boolean", "description": "OR instead of AND"},
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_search",
        "description": (
            "Regex over the decompiled source of every function in a program, built once and "
            "cached on disk. Answers 'which functions mention X' across a whole binary without "
            "decompiling it yourself; a later ghlab_decompile of a hit comes from the cache."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "regex": {"type": "string", "description": "regex over decompiled C (case-insensitive)"},
                "context": {"type": "integer", "minimum": 0, "description": "lines around each hit"},
                "limit": _LIMIT,
                "refresh": {"type": "boolean", "description": "rebuild the cached corpus"},
            },
            "required": ["binary", "regex"],
        },
    },
    {
        "name": "ghlab_names",
        "description": (
            "Recover method names from assertion strings (Class::Method : failure). Cheap way "
            "to turn 70k anonymous functions into a named map; filter with a regex."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "query": {"type": "string", "description": "regex on the recovered name"},
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_symbols",
        "description": (
            "Search the symbol table by regex: class namespaces, vtable labels, RTTI type "
            "descriptors, globals. On a stripped MSVC DLL this is where the class names live; "
            "indexed on disk, so repeats are cheap."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "query": {"type": "string", "description": "regex over name or class namespace"},
                "kind": {
                    "type": "string",
                    "description": "regex over the kind: Function, Label, Class, Namespace, Global",
                },
                "limit": _LIMIT,
                "offset": {"type": "integer", "minimum": 0, "description": "skip N matches"},
                "refresh": {"type": "boolean", "description": "rebuild the cached table"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_vtable",
        "description": (
            "Virtual dispatch table: dump every slot (resolved to a function, with pure/stub "
            "flags) and the class name from the MSVC RTTI CompleteObjectLocator in front of it. "
            "`func` runs it backwards: which vtables hold this function, and in which slot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {
                    "type": "string",
                    "description": "vtable address (0x...) or a class-name regex",
                },
                "func": {
                    "type": "string",
                    "description": "instead: which vtables contain this function",
                },
                "limit": {"type": "integer", "minimum": 1, "description": "max slots per table"},
                "matches": {"type": "integer", "minimum": 1, "description": "max tables"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_vtables",
        "description": (
            "Whole-program vtable index: one scan of read-only memory finds every table, its "
            "RTTI class name and its slots, then answers 'which class implements this' "
            "instantly. `class` filters by class/symbol regex; `func` is the reverse lookup "
            "(slot -> classes); `slot` is the grouped reverse lookup (one slot offset -> every "
            "implementation with the classes that use it). Cached on disk; `refresh` rebuilds."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "class": {"type": "string", "description": "regex over the RTTI class name"},
                "func": {
                    "type": "string",
                    "description": "instead: which tables hold this function, and in which slot",
                },
                "limit": {"type": "integer", "minimum": 1, "description": "max tables"},
                "slots": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "max slots resolved per table (0 = listing only)",
                },
                "min_slots": {"type": "integer", "minimum": 1, "description": "min run length"},
                "slot": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "instead: one slot offset in bytes (e.g. 4352 = 0x110); returns every "
                        "implementation of that slot, ranked by how many tables use it"
                    ),
                },
                "refresh": {"type": "boolean", "description": "rebuild the cached index"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_imports",
        "description": (
            "Drill into imports: for each API, how many distinct functions call it, the biggest "
            "callers, and its risk group. Use after digest when a group looks interesting "
            "(e.g. group='registry' or match='^Reg')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "match": {"type": "string", "description": "regex on import or library name"},
                "group": {
                    "type": "string",
                    "description": "anti, crypto, exec, file, inject, network, registry, ui",
                },
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_exports",
        "description": (
            "What this binary offers to callers (PE exports, ELF .dynsym), each with its "
            "demangled C++ name. The mirror of ghlab_imports: use it on a DLL/SO to see its API "
            "surface, or on a plugin to find the entry point the host calls."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "match": {
                    "type": "string",
                    "description": "regex on the mangled or demangled name",
                },
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_offsets",
        "description": (
            "Attribute every [base + constant] access in a function to the parameter or local "
            "it comes from. An offset alone is not a fact: ctx+0x178 and doc+0x178 are different "
            "fields in different objects."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "function name or 0x address"},
                "offset": {"type": "string", "description": "only this offset, e.g. 0x178"},
                "limit": _LIMIT,
            },
            "required": ["binary", "target"],
        },
    },
    {
        "name": "ghlab_struct",
        "description": (
            "Infer a C struct from one function's [base + offset] accesses: width vote per "
            "offset, gaps materialised so offsets stay true, `--create` installs the type. "
            "Faster and more honest than guessing a layout from a decompiled listing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "function name or 0x address"},
                "base": {"type": "string", "description": "base variable (default: busiest param)"},
                "offset": {"type": "string", "description": "only this field, e.g. 0x18"},
                "name": {"type": "string", "description": "type name"},
                "types": {
                    "type": "string",
                    "description": "override widths: 0x18=float,0x20=void *",
                },
                "fields": {
                    "type": "string",
                    "description": "name+type fields: 0x18=refcount:int,0x20=next:Foo *",
                },
                "pointer": {
                    "type": "string",
                    "description": "offsets that are pointers: 0x20,0x28",
                },
                "create": {"type": "boolean", "description": "install the type in the program"},
                "limit": _LIMIT,
            },
            "required": ["binary", "target"],
        },
    },
    {
        "name": "ghlab_structs",
        "description": (
            "List the structs actually installed in the program (from `struct --create`, a PDB, "
            "or by hand) with each field's offset, type and size. The read-back half of "
            "ghlab_struct: check what is there instead of re-inferring and hoping."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "query": {"type": "string", "description": "regex on the struct name"},
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_scan",
        "description": (
            "Displacement search: which instructions read/write struct field +0xNN. Use it when "
            "you know a struct layout but not its consumers (decompiled text grep misses XMM "
            "operands). Filter by mnemonic with `op`, narrow with `func` or `range`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "offset": {
                    "type": "string",
                    "description": (
                        "field offset, e.g. '0x54' (omit when using `hex`, or when "
                        "sweeping `imm` on its own)"
                    ),
                },
                "hex": {
                    "type": "string",
                    "description": "byte pattern with ?? wildcards, e.g. '48 8B ?? 05' (alternative to `offset`)",
                },
                "range": {"type": "string", "description": "0xSTART-0xEND to limit the sweep"},
                "func": {"type": "string", "description": "only scan one function's body"},
                "op": {"type": "string", "description": "regex on the mnemonic, e.g. '^MOVSS$'"},
                "stack": {"type": "boolean", "description": "also report [RSP/RBP+..] locals"},
                "imm": {
                    "type": "string",
                    "description": (
                        "immediate: '4', '0x4' or '0..5'. A filter when offset is given; "
                        "a sweep of its own when it is not (find every user of a property "
                        "id like 0xe0000041)"
                    ),
                },
                "writes": {
                    "type": "boolean",
                    "description": "only instructions that write the field, not just touch it",
                },
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_decompile",
        "description": (
            "Decompile one function, a name regex, or a batch; `grep` filters server-side and "
            "returns only matching lines (`context` adds lines around each hit). A 3000-line "
            "function can be cut with `line_from`/`line_to` instead of truncated at the head. "
            "Results are cached, so repeats are ~13x faster."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "function name or 0x address"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "match": {"type": "string", "description": "regex over function names"},
                "grep": {
                    "type": "string",
                    "description": "regex over decompiled text (no code returned)",
                },
                "context": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "lines of context around each grep hit (use with grep)",
                },
                "line_from": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "first line of a big function (1-based); pair with line_to",
                },
                "line_to": {"type": "integer", "minimum": 1},
                "max_lines": {"type": "integer", "minimum": 0},
                "limit": _LIMIT,
                "include_callees": {"type": "boolean"},
                "include_callers": {"type": "boolean"},
                "refresh": {"type": "boolean", "description": "bypass the decompiler cache"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_diff",
        "description": (
            "Functional difference between two programs: matched functions (by signature, address, "
            "name or similarity), added/removed ones, and per-function deltas (size, instructions, "
            "blocks, strings, imports, constants) plus section hashes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "a": _BIN,
                "b": _BIN,
                "match": {"type": "string", "description": "regex filter on function names"},
                "limit": _LIMIT,
                "min_score": {"type": "number"},
            },
            "required": ["a", "b"],
        },
    },
    {
        "name": "ghlab_slice",
        "description": (
            "Reverse call-graph slice: shortest chain of callers from an import/function back to "
            "entry/main. Tells you whether a code path is reachable at all (`reaches_entry`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "to": {"type": "string", "description": "import or function name (regex)"},
                "from": {"type": "string", "description": "stop at a caller matching this"},
                "depth": {"type": "integer", "minimum": 1},
                "limit": _LIMIT,
                "code": {"type": "boolean", "description": "include the caller's decompiled body"},
            },
            "required": ["binary", "to"],
        },
    },
    {
        "name": "ghlab_emulate",
        "description": (
            "Run one function on the P-code emulator with seeded arguments (Win64 ABI) and report "
            "the return value, memory writes and a scratch buffer. Use for string decryption or "
            "config parsing without a debugger; imported calls are stubbed. Pass `breaks` "
            "(hex addresses or symbols) to stop before an instruction and get every general "
            "register — a poor man's debugger for probing what a function computed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "max_insns": {"type": "integer", "minimum": 1},
                "buffer": {"type": "integer", "description": "scratch bytes to allocate and dump"},
                "dump": {"type": "array", "items": {"type": "string"}},
                "breaks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "stop before these addresses (hex or symbol) and report registers",
                },
            },
            "required": ["binary", "target"],
        },
    },
    {
        "name": "ghlab_cross_xref",
        "description": (
            "Search string data across every program in the project and list the functions that "
            "reference each hit. Answers 'which other samples talk to this host / use this config'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "binary": _BIN, "limit": _LIMIT},
            "required": ["query"],
        },
    },
    {
        "name": "ghlab_similar",
        "description": (
            "Find the same logic in other programs: compare a function's strings/imports/constants/"
            "size fingerprint against every other program and rank matches."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string"},
                "against": _BIN,
                "limit": _LIMIT,
                "min_score": {"type": "number"},
            },
            "required": ["binary", "target"],
        },
    },
    {
        "name": "ghlab_note",
        "description": (
            "Record a durable finding: appends to `<project>/.ghlab/notes/<binary>.json` and mirrors "
            "it as a Ghidra bookmark so a human in the GUI sees the same thing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "text": {"type": "string"},
                "at": {"type": "string", "description": "function name or 0x address"},
                "tag": {"type": "string", "description": "grouping label, e.g. c2/crypto/loader"},
                "assert": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "checkable claims about that function, e.g. const=0x41, string=Autosave, "
                        "import=RegSetValueExW, calls=FUN_140010350, size>=200, "
                        "decomp='TypoTextNotify<65537>' (regex on the decompiled C). Any kind "
                        "also takes != for 'must not appear'."
                    ),
                },
            },
            "required": ["binary", "text"],
        },
    },
    {
        "name": "ghlab_verify",
        "description": (
            "Re-run every claim stored by ghlab_note and report pass/fail. Use it before you "
            "trust your own earlier conclusions, and before writing them into a report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "id": {"type": "array", "items": {"type": "integer"}},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_map",
        "description": (
            "Batch primitive: pick a set of functions with `from` (name:/import:/calls:/string:/"
            "const:/addr:), then either decompile them or collect their strings/imports/calls/"
            "constants. `grep` keeps only matching lines, so a 200-function sweep costs one "
            "call and returns only the hits. Use this instead of looping ghlab_decompile."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "from": {"type": "string", "description": "selector, default all"},
                "op": {
                    "type": "string",
                    "enum": ["decompile", "strings", "imports", "calls", "consts"],
                },
                "grep": {"type": "string", "description": "regex over source lines / entries"},
                "limit": _LIMIT,
                "hits": {"type": "integer", "description": "max hits per function"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_decrypt",
        "description": (
            "Break a small blob of ciphertext: tries single-byte xor/add/rot, utf-16 and base64, "
            "keeps only candidates that look like real strings, and ranks them. Pass `hex` or a "
            "`binary` plus `addr`/`len` to read it from program memory. Use this instead of "
            "guessing keys or writing a script for a 20-byte blob."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "hex": {"type": "string", "description": "ciphertext as hex"},
                "binary": _BIN,
                "addr": {"type": "string", "description": "where the blob lives"},
                "len": {"type": "integer", "description": "bytes to read, default 64"},
                "ciphers": {"type": "array", "items": {"type": "string"}},
                "min_printable": {"type": "number"},
                "limit": _LIMIT,
            },
        },
    },
    {
        "name": "ghlab_types",
        "description": (
            "Bulk-apply external knowledge: a map file of `target = C declaration` pairs "
            "(signatures when it contains parentheses, data types otherwise) from headers, "
            "PDB dumps or a colleague's notes. One transaction, one save, per-item failures "
            "reported instead of aborting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "from": {"type": "string", "description": "path to .json or `target = decl` text"},
                "dry_run": {"type": "boolean"},
            },
            "required": ["binary", "from"],
        },
    },
    {
        "name": "ghlab_pdb",
        "description": (
            "Apply a matching PDB: symbols and types come from the debug symbols instead of "
            "guessing. Refuses cleanly (functions unchanged) when the PDB does not match."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "file": {"type": "string", "description": "path to the .pdb"},
                "untrusted": {"type": "boolean", "description": "allow unsigned/untrusted pdb"},
            },
            "required": ["binary", "file"],
        },
    },
    {
        "name": "ghlab_fid",
        "description": (
            "Identify library functions with the user's FunctionID databases (.fidb): matched "
            "functions are renamed to their library name. Changes the project, so it is refused "
            "under GHLAB_READONLY. `list: true` shows which databases are installed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "list": {"type": "boolean", "description": "list the .fidb libraries instead"},
                "limit": {"type": "integer", "description": "renames to return (default 200)"},
            },
            "required": [],
        },
    },
    {
        "name": "ghlab_job",
        "description": (
            "Run a command in the background and return at once, for work that takes minutes "
            "(full decompiles, scans, analysis): `run` names the command, `args` carries its "
            "parameters as key=value pairs split on ';'. Then poll with `list: true` or "
            '`id: "j3"`; stop it with ghlab_cancel. Errors in the parameters come back '
            "immediately, not as a failed job."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "run": {"type": "string", "description": "command to run, e.g. decompile"},
                "binary": _BIN,
                "args": {
                    "type": "string",
                    "description": "its params as key=value pairs split on ';', e.g. targets=main;grep=memcpy",
                },
                "list": {"type": "boolean", "description": "list the jobs instead of starting one"},
                "id": {"type": "string", "description": "return this job's result"},
                "wait": {"type": "boolean", "description": "block until it finishes"},
            },
            "required": [],
        },
    },
    {
        "name": "ghlab_cancel",
        "description": (
            "Ask a running or queued job to stop. Ghidra checks its monitor between steps, so "
            "this stops between steps: one long decompile finishes first."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "job id, e.g. j3"},
                "all": {"type": "boolean", "description": "stop everything queued or running"},
            },
            "required": [],
        },
    },
    {
        "name": "ghlab_projects",
        "description": (
            "List the configured Ghidra projects, which daemons are up, and the binaries each "
            "one owns. Use it to find which project holds a binary before naming it; every other "
            "tool accepts project=<name> when a binary name exists in more than one project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"refresh": {"type": "boolean", "description": "drop cached lists"}},
        },
    },
    {
        "name": "ghlab_report",
        "description": "Markdown report for one binary: digest summary, hubs, size buckets and findings.",
        "inputSchema": {
            "type": "object",
            "properties": {"binary": _BIN, "top": _LIMIT},
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_notes",
        "description": (
            "Read back stored findings (the project's long-term memory) with filters. "
            "Omit `binary` to read every program's findings. Use this before re-deriving "
            "something an earlier session already established."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "tag": {"type": "string", "description": "only findings with this tag"},
                "at": {"type": "string", "description": "only findings at this address/symbol"},
                "query": {"type": "string", "description": "regex over the finding text"},
                "limit": _LIMIT,
            },
        },
    },
    {
        "name": "ghlab_audit",
        "description": (
            "Re-check every stored claim across the project and list the ones that no longer "
            "hold: the evidence layer's own regression test."
        ),
        "inputSchema": {"type": "object", "properties": {"binary": _BIN}},
    },
    {
        "name": "ghlab_overview",
        "description": "One line per program in the project: facts, notes, failing claims, last change.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "ghlab_strings",
        "description": (
            "String data in one binary, filtered by a regex; `refs` answers the follow-up question "
            "(which functions use it) in the same call. Start here when what you have is a literal "
            "(a URL, a registry key, a format string) rather than an imported API."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "query": {"type": "string", "description": "regex over the string value"},
                "refs": {"type": "boolean", "description": "add the functions that use each hit"},
                "limit": _LIMIT,
                "offset": {"type": "integer", "description": "skip this many hits"},
                "refresh": {"type": "boolean", "description": "rebuild the string index"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_xrefs",
        "description": (
            "Who references this address, function or symbol: call sites and data reads. The "
            "reverse edge of ghlab_graph — use it when you already know the target and want its "
            "callers, instead of walking the call tree down from a guess. Each row names the "
            "memory block the reference comes from when it is not .text: a DATA reference from "
            ".pdata/.reloc is an exception or relocation record, not a function pointer table."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "address, function name or symbol"},
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "several targets in one call",
                },
                "limit": _LIMIT,
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_functions",
        "description": (
            "The function roster: address, size and prototype, filtered by a regex on the name. "
            "Cheaper than ghlab_digest when you only need to know what exists before picking targets. "
            "Pass `at` an address to get the single function whose body contains it - the roster "
            "is paged by `limit`, so answering that question from a listing is unreliable."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "match": {"type": "string", "description": "regex over function names"},
                "limit": _LIMIT,
                "offset": {"type": "integer", "description": "skip this many functions"},
                "at": {
                    "type": "string",
                    "description": "address to look up; returns the function containing it",
                },
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_info",
        "description": (
            "Program metadata: format, language, compiler, image base, entry points, section and "
            "hash facts. Ask this before interpreting an address — a DLL and a raw dump need "
            "different reading."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"binary": _BIN},
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_journal",
        "description": (
            "What was already changed in this project and when (import/analyze/rename/comment/"
            "patch/set_type/types/pdb/note), newest last. Check it before concluding that the "
            "code you are reading is the vendor's."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "op": {"type": "string", "description": "only this command's entries"},
                "since": {"type": "string", "description": "only entries at/after this time"},
                "limit": _LIMIT,
            },
        },
    },
    {
        "name": "ghlab_graph",
        "description": (
            "Call tree from one function, with depth and direction, optionally rendered as "
            "dot/mermaid/svg (`out` writes the file and returns its path). Use it to find the "
            "few hubs worth reading instead of decompiling everything."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "function name or address"},
                "direction": {"type": "string", "enum": ["down", "up", "both"]},
                "depth": {"type": "integer", "description": "levels to walk, default 3"},
                "format": {"type": "string", "enum": ["dot", "mermaid", "svg", "json"]},
                "out": {"type": "string", "description": "write the rendered graph here"},
                "limit": _LIMIT,
            },
            "required": ["binary", "target"],
        },
    },
    {
        "name": "ghlab_bytes",
        "description": (
            "Raw memory as hex+ascii (capped at 64 KiB, `truncated` when the block ends first). "
            "Use it to confirm one constant or struct field without paying for a full decompile."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "addr": {"type": "string", "description": "start address"},
                "size": {"type": "integer", "description": "bytes to read (capped at 65536)"},
            },
            "required": ["binary", "addr"],
        },
    },
    {
        "name": "ghlab_disasm",
        "description": (
            "Instructions exactly as the listing renders them (addr/bytes/text), so you can "
            'answer "which register does that store use" without trusting the decompiler\'s '
            "variable folding. Start at a function entry (`target`) or a bare `addr`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": {"type": "string", "description": "function name or 0xaddr"},
                "addr": {"type": "string", "description": "start address, when there is no target"},
                "count": {"type": "integer", "description": "instructions (capped at 4096)"},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "ghlab_rename",
        "description": (
            "Rename a function in the project database. The change is saved to the Ghidra "
            "project and appears in every later decompile; a wrong name is repaired by "
            "renaming again, and `ghlab_journal` records both."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": _TARGET,
                "new": {"type": "string", "description": "new function name"},
            },
            "required": ["binary", "target", "new"],
        },
    },
    {
        "name": "ghlab_set_var",
        "description": (
            "Rename a local variable or parameter inside one function (e.g. local_18 -> buf, "
            "param_1 -> ctx). Unlike ghlab_rename this reaches decompiler locals that are not "
            "listing symbols; the change is saved and every use follows."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": _TARGET,
                "old": {"type": "string", "description": "current name, e.g. local_18"},
                "new": {"type": "string", "description": "new C identifier"},
            },
            "required": ["binary", "target", "old", "new"],
        },
    },
    {
        "name": "ghlab_comment",
        "description": (
            "Write a decompiler or listing comment at a function or address. Comments are the "
            "cheapest way to hand context to the next session; they survive in the project and "
            "show up in later decompiles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": _TARGET,
                "text": {"type": "string", "description": "comment text"},
                "type": {
                    "type": "string",
                    "description": "decompiler (default) or listing/eol/plate/pre",
                },
            },
            "required": ["binary", "target", "text"],
        },
    },
    {
        "name": "ghlab_set_type",
        "description": (
            "Apply a prototype to a function ('int f(char *s, unsigned n)') or a data type to "
            "a location ('char[64]', 'void *'). Fixed types make later decompiles readable and "
            "are the usual fix for a wall of undefined variables."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "target": _TARGET,
                "decl": {"type": "string", "description": "C declaration to apply"},
            },
            "required": ["binary", "target", "decl"],
        },
    },
    {
        "name": "ghlab_patch",
        "description": (
            "Overwrite bytes at an address (hex string or nop count), optionally verifying the "
            "old bytes first. The original bytes are kept, so `ghlab revert` undoes it; this "
            "changes the program, not just the annotations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": _BIN,
                "addr": {"type": "string", "description": "address to patch"},
                "bytes": {"type": "string", "description": "new bytes as hex, e.g. '90 90'"},
                "nop": {"type": "integer", "description": "write this many 0x90 instead"},
                "expect": {"type": "string", "description": "refuse unless the old bytes match"},
            },
            "required": ["binary", "addr"],
        },
    },
]

# tool name -> daemon command
_COMMANDS = {
    "ghlab_digest": "digest",
    "ghlab_find": "find",
    "ghlab_search": "search",
    "ghlab_names": "names",
    "ghlab_imports": "imports",
    "ghlab_exports": "exports",
    "ghlab_symbols": "symbols",
    "ghlab_vtable": "vtable",
    "ghlab_vtables": "vtables",
    "ghlab_scan": "scan",
    "ghlab_offsets": "offsets",
    "ghlab_struct": "struct",
    "ghlab_structs": "structs",
    "ghlab_decompile": "decompile",
    "ghlab_diff": "diff",
    "ghlab_slice": "slice",
    "ghlab_emulate": "emulate",
    "ghlab_cross_xref": "cross_xref",
    "ghlab_similar": "similar",
    "ghlab_note": "note",
    "ghlab_verify": "verify",
    "ghlab_map": "map",
    "ghlab_types": "types",
    "ghlab_pdb": "pdb",
    "ghlab_fid": "fid",
    "ghlab_job": "job",
    "ghlab_cancel": "cancel",
    "ghlab_projects": "projects",
    "ghlab_decrypt": "decrypt",
    "ghlab_report": "report",
    "ghlab_notes": "notes",
    "ghlab_audit": "audit",
    "ghlab_overview": "overview",
    "ghlab_strings": "strings",
    "ghlab_xrefs": "xrefs",
    "ghlab_functions": "functions",
    "ghlab_info": "info",
    "ghlab_journal": "journal",
    "ghlab_graph": "graph",
    "ghlab_bytes": "bytes",
    "ghlab_disasm": "disasm",
    "ghlab_rename": "rename",
    "ghlab_set_var": "set_var",
    "ghlab_comment": "comment",
    "ghlab_set_type": "set_type",
    "ghlab_patch": "patch",
}

# Tools that change the program database or the file on disk.  Off by default: an agent
# that only reads should not be one mistyped argument away from a patch, and a client that
# wants them says so once, in its own configuration.
_WRITE_TOOLS = (
    "ghlab_rename",
    "ghlab_set_var",
    "ghlab_comment",
    "ghlab_set_type",
    "ghlab_patch",
    "ghlab_types",
    "ghlab_pdb",
    "ghlab_fid",
)

# Read-only in the sense that matters to a client: they cannot destroy an annotation.
# `ghlab_note` appends, `ghlab_cancel` stops work, `ghlab_job` starts work.
_STATE_TOOLS = ("ghlab_note", "ghlab_cancel", "ghlab_job")

# The eight tools that answer most questions about a binary, for clients whose context
# cannot hold 40 tool descriptions (each is ~250 tokens of schema).
_CORE_TOOLS = (
    "ghlab_digest",
    "ghlab_find",
    "ghlab_decompile",
    "ghlab_xrefs",
    "ghlab_strings",
    "ghlab_functions",
    "ghlab_note",
    "ghlab_verify",
)


def _annotations(name: str) -> dict[str, Any]:
    """MCP behaviour hints, so a client can auto-approve reads and confirm writes."""
    if name in _WRITE_TOOLS:
        return {
            "title": name.removeprefix("ghlab_").replace("_", " "),
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": name in {
                "ghlab_rename",
                "ghlab_set_var",
                "ghlab_comment",
                "ghlab_set_type",
            },
            "openWorldHint": False,
        }
    if name in _STATE_TOOLS:
        return {
            "title": name.removeprefix("ghlab_").replace("_", " "),
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        }
    return {
        "title": name.removeprefix("ghlab_").replace("_", " "),
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }


def write_enabled() -> bool:
    """GHLAB_MCP_WRITE=1 opts a client into rename/comment/set_type/patch and friends."""
    return os.environ.get("GHLAB_MCP_WRITE", "").strip().lower() in {"1", "true", "yes", "on"}


def _profile() -> str:
    """GHLAB_MCP_PROFILE=core trims tools/list to the eight that carry the workflow."""
    value = os.environ.get("GHLAB_MCP_PROFILE", "").strip().lower()
    if value in {"", "full", "all"}:
        return "full"
    if value == "core":
        return "core"
    if not getattr(_profile, "_warned", False):
        _profile._warned = True  # ty: ignore[unresolved-attribute]
        sys.stderr.write(
            f"ghlab.mcp: unknown GHLAB_MCP_PROFILE {value!r}; using 'full' "
            f"(known: core, full){chr(10)}"
        )
        sys.stderr.flush()
    return "full"


def active_tools() -> list[dict[str, Any]]:
    """The tools this client may see: profile, then the write switch, then annotations."""
    profile = _profile()
    writes = write_enabled()
    out: list[dict[str, Any]] = []
    for tool in TOOLS:
        name = str(tool["name"])
        if profile == "core" and name not in _CORE_TOOLS:
            continue
        if name in _WRITE_TOOLS and not writes:
            continue
        entry = dict(tool)
        entry["annotations"] = _annotations(name)
        out.append(entry)
    return out


def _disabled_reason(name: str) -> str:
    """Say why a tool the daemon has is not on offer, instead of 'unknown tool'."""
    if name in _WRITE_TOOLS and not write_enabled():
        return (
            f"{name} changes the program database and is off by default; "
            f"set GHLAB_MCP_WRITE=1 in the client's environment and restart it"
        )
    if _profile() == "core" and name in _COMMANDS:
        return (
            f"{name} is not in the 'core' tool set (GHLAB_MCP_PROFILE=core); "
            f"use GHLAB_MCP_PROFILE=full, or run the same query with `ghlab {_COMMANDS[name]}`"
        )
    return f"unknown tool {name!r}"


_LIST_KEYS = {
    "import",
    "string",
    "calls",
    "targets",
    "args",
    "dump",
    "assert",
    "id",
    "seed",
    "stub",
}


def _autostart_enabled() -> bool:
    return os.environ.get("GHLAB_AUTOSTART", "").strip().lower() in {"1", "true", "yes", "on"}


def _start_target(target: Any) -> bool:
    """Bring one project's daemon up on first use, so an agent needs no shell step.

    Called only after a call has already failed: starting eagerly would block the
    MCP `initialize` handshake for the 30-45 s of a cold JVM.
    """
    from argparse import Namespace

    from . import cli

    tail = str(target.url).rsplit(":", 1)[-1].strip("/")
    args = Namespace(
        host=str(target.url).split("//")[-1].rsplit(":", 1)[0] or "127.0.0.1",
        port=int(tail) if tail.isdigit() else config.default_port(),
        project_dir=target.project_dir or config.default_project_dir(),
        project_name=target.project_name or target.name,
        wait=400,
    )
    sys.stderr.write(
        f"ghlab.mcp: {target.name} daemon is down, starting it (once per session){chr(10)}"
    )
    sys.stderr.flush()
    try:
        # cmd_start narrates on stdout ("spawning pid", ".ready on ..."), and our stdout
        # *is* the JSON-RPC stream: one stray line and every client reports a parse error.
        with contextlib.redirect_stdout(sys.stderr):
            return cli.cmd_start(args) == 0
    except Exception as ex:  # noqa: BLE001 - a failed autostart must not kill the MCP server
        sys.stderr.write(
            f"ghlab.mcp: autostart of {target.name} failed: {type(ex).__name__}: {ex}{chr(10)}"
        )
        sys.stderr.flush()
        return False


def _as_params(_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Tool arguments are the daemon's parameters, with a few small normalisations."""
    params: dict[str, Any] = {}
    for key, value in (args or {}).items():
        if value is None:
            continue
        if key in _LIST_KEYS and isinstance(value, str):
            value = [value]
        if key == "from":  # `from` is legal in JSON, but keep parity with the CLI shim
            params["from"] = value
            continue
        params[key] = value
    return params


def _text(payload: Any) -> dict[str, Any]:
    body = (
        payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    )
    return {"content": [{"type": "text", "text": body}]}


def _error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def call_tool(
    name: str, args: dict[str, Any], call: Callable[..., Any], rid: str = ""
) -> dict[str, Any]:
    if name not in _COMMANDS:
        return _error(f"unknown tool {name!r}")
    if name in _WRITE_TOOLS and not write_enabled():
        return _error(_disabled_reason(name))
    if _profile() == "core" and name not in _CORE_TOOLS:
        return _error(_disabled_reason(name))
    params = _as_params(name, args)
    if rid:  # transport metadata: the daemon strips it before validating parameters
        params["rid"] = rid
    try:
        return _text(call(_COMMANDS[name], **params))
    except RemoteError as ex:
        return _error(f"{name} failed: {ex}")
    except Exception as ex:  # noqa: BLE001
        return _error(f"{name} failed: {type(ex).__name__}: {ex}")


def programs(call: Callable[..., Any]) -> list[dict[str, Any]]:
    """Program names plus the cheap facts a client wants before it asks anything."""
    out: list[dict[str, Any]] = []
    names = call("binaries").get("binaries") or []
    for binfo in names:
        name = binfo.get("name") if isinstance(binfo, dict) else str(binfo or "")
        if not name:
            continue
        row: dict[str, Any] = {"name": name}
        try:
            info = call("info", binary=name)
            row["md5"] = info.get("md5")
            row["language"] = info.get("language")
            row["compiler"] = info.get("compiler")
            row["functions"] = info.get("functions")
        except Exception:  # noqa: BLE001 - listing must survive a half-broken project
            pass
        out.append(row)
    return out


def _resource_uris(call: Callable[..., Any]) -> list[dict[str, str]]:
    out = [
        {"uri": "ghlab://programs", "name": "programs", "mimeType": "application/json"},
        {
            "uri": "ghlab://protocol",
            "name": "protocol",
            "mimeType": "application/json",
            "description": "self-describing command table of the daemon",
        },
    ]
    try:
        for row in programs(call):
            name = row["name"]
            hint = ", ".join(
                str(row[k]) for k in ("language", "functions") if row.get(k) not in (None, "")
            )
            for kind, what in (("digest", "one-shot triage"), ("notes", "recorded findings")):
                out.append(
                    {
                        "uri": f"ghlab://program/{name}/{kind}",
                        "name": f"{name} {kind}",
                        "mimeType": "application/json",
                        "description": f"{what} for {name}" + (f" ({hint})" if hint else ""),
                    }
                )
    except Exception:  # noqa: BLE001 - resources are best effort
        pass
    return out


def read_resource(uri: str, call: Callable[..., Any]) -> dict[str, Any]:
    if uri == "ghlab://programs":
        return _text({"programs": programs(call)})
    if uri == "ghlab://protocol":
        return _text(call("ping"))
    parts = uri.removeprefix("ghlab://program/").split("/")
    if len(parts) != 2:
        raise ValueError(f"unknown resource {uri!r}")
    name, kind = parts
    if kind == "digest":
        return _text(call("digest", binary=name))
    if kind == "notes":
        return _text(call("notes", binary=name))
    raise ValueError(f"unknown resource {uri!r}")


PROMPTS: list[dict[str, Any]] = [
    {
        "name": "triage",
        "description": (
            "Triage a binary: the digest is fetched and inlined, followed by the next steps in "
            "token order (find -> slice -> decompile -> note -> report)."
        ),
        "arguments": [{"name": "binary", "required": True, "description": _BIN["description"]}],
    },
    {
        "name": "diff-review",
        "description": "Explain what changed between two builds, with the diff already attached.",
        "arguments": [
            {"name": "a", "required": True, "description": "original program"},
            {"name": "b", "required": True, "description": "changed program"},
        ],
    },
]


def _inline(call: Callable[..., Any], cmd: str, formatter: str = "", **params: Any) -> str:
    """Render a daemon answer for a prompt.

    Human formatters are preferred: the CLI's digest is ~450 tokens, while the same
    payload pretty-printed as JSON is four times that.
    """
    try:
        result = call(cmd, **params)
    except Exception as ex:  # noqa: BLE001
        return f"(daemon could not answer {cmd}: {type(ex).__name__}: {ex})"
    if formatter:
        try:
            from . import cli

            return str(getattr(cli, formatter)(result))
        except Exception:  # noqa: BLE001 - fall through to raw JSON
            pass
    return json.dumps(result, ensure_ascii=False)


def get_prompt(name: str, args: dict[str, Any], call: Callable[..., Any]) -> dict[str, Any]:
    """Prompt templates exist so a client can start correctly without reading docs."""
    args = args or {}
    if name == "triage":
        binary = str(args.get("binary") or "").strip()
        if not binary:
            raise ValueError("the triage prompt needs a `binary` argument")
        lines = [
            f"Triage {binary}. Weigh behaviour over strings; say `unknown` rather than guess.",
            "",
            f"Digest for {binary}, already fetched - do not call ghlab_digest again:",
            "```",
            _inline(call, "digest", "fmt_digest", binary=binary),
            "```",
            "",
            "Work in this order and stop as soon as the question is answered:",
            "1. ghlab_find on the imports that matter (persistence, network, crypto, injection).",
            "2. ghlab_slice from those imports to check they are reachable from entry.",
            "3. ghlab_decompile only the functions the two steps surfaced; try `grep` before whole bodies.",
            "4. Persist reusable conclusions with ghlab_note (tag: c2 / crypto / loader / anti).",
            "5. Finish with ghlab_report and cite note ids as evidence.",
        ]
        return {
            "description": f"triage {binary}",
            "messages": [
                {"role": "user", "content": {"type": "text", "text": chr(10).join(lines)}}
            ],
        }
    if name == "diff-review":
        a, b = str(args.get("a") or ""), str(args.get("b") or "")
        if not a or not b:
            raise ValueError("the diff-review prompt needs `a` and `b` arguments")
        lines = [
            f"Explain what changed between {a} (before) and {b} (after).",
            "",
            "Diff already computed - do not call ghlab_diff again:",
            "```",
            _inline(call, "diff", "fmt_diff", a=a, b=b, limit=5),
            "```",
            "",
            "Then: decompile the changed functions on both sides (same names usually survive),",
            "say which change is functional and which is noise (addresses, constants, inlining),",
            "and if this looks like a security fix, name the bug class and the guard that was added.",
        ]
        return {
            "description": f"diff {a} -> {b}",
            "messages": [
                {"role": "user", "content": {"type": "text", "text": chr(10).join(lines)}}
            ],
        }
    raise ValueError(f"unknown prompt {name!r}")


class _InFlight:
    """What each running tools/call became at the daemon, so a cancel can reach it.

    The daemon serialises work behind one lock, so a `rid` it recognises is unambiguous:
    cancelling it flips the monitor the running call is checking between Ghidra steps.
    """

    def __init__(self, cancel: Callable[[str], None] | None = None) -> None:
        self.cancel_fn = cancel
        self._lock = threading.Lock()
        self._rids: dict[Any, str] = {}
        self._cancelled: set[Any] = set()
        self._serial = itertools.count(1)

    def start(self, mid: Any) -> str:
        rid = f"mcp{os.getpid()}-{next(self._serial)}"
        with self._lock:
            self._rids[mid] = rid
        return rid

    def cancel(self, mid: Any) -> bool:
        """Ask the daemon to stop, and remember that this call owes the client -32800."""
        with self._lock:
            rid = self._rids.get(mid)
            if rid is None:
                return False
            self._cancelled.add(mid)
        if self.cancel_fn is not None:
            with contextlib.suppress(Exception):
                self.cancel_fn(rid)
        return True

    def finish(self, mid: Any) -> bool:
        """Deregister a finished call; True if it was cancelled while it ran."""
        with self._lock:
            self._rids.pop(mid, None)
            was = mid in self._cancelled
            self._cancelled.discard(mid)
        return was

    def busy(self) -> list[str]:
        with self._lock:
            return sorted(self._rids.values())


def handle(
    msg: dict[str, Any],
    call: Callable[..., Any],
    calls: _InFlight | None = None,
) -> dict[str, Any] | None:
    """One JSON-RPC message in, one (or no) response out."""
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method is None:  # a response; we never send requests
        return None
    if method == "notifications/cancelled":
        # A client gives up on a request (timeout, user interrupt). Stop the daemon too:
        # otherwise a 60 s decompile keeps the lock while nobody is waiting for it.
        if calls is not None:
            calls.cancel(params.get("requestId"))
        return None
    if mid is None:  # notification
        return None

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def fail(code: int, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": text}}

    if method == "initialize":
        asked = str(params.get("protocolVersion") or "")
        return ok(
            {
                "protocolVersion": asked if asked in SUPPORTED_VERSIONS else PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {"name": "ghlab", "version": __version__},
                "instructions": (
                    "Ghidra-backed RE tools. Start with ghlab_digest, then narrow with ghlab_find / "
                    "ghlab_slice before decompiling; record conclusions with ghlab_note."
                ),
            }
        )
    if method == "ping":
        return ok({})
    if method == "logging/setLevel":
        # we log to stderr, which needs no level; answering beats -32601 in a client log
        return ok({})
    if method == "resources/templates/list":
        # every ghlab:// uri is concrete (ghlab://programs, ghlab://notes/...), so none
        return ok({"resourceTemplates": []})
    if method == "tools/list":
        return ok({"tools": active_tools()})
    if method == "tools/call":
        name = params.get("name") or ""
        rid = calls.start(mid) if calls is not None else ""
        try:
            result = call_tool(name, params.get("arguments") or {}, call, rid=rid)
        finally:
            cancelled = calls.finish(mid) if calls is not None else False
        if cancelled:
            return fail(-32800, f"{name} was cancelled by the client")
        return ok(result)
    if method == "resources/list":
        return ok({"resources": _resource_uris(call)})
    if method == "prompts/list":
        return ok({"prompts": PROMPTS})
    if method == "prompts/get":
        try:
            return ok(
                get_prompt(str(params.get("name") or ""), params.get("arguments") or {}, call)
            )
        except Exception as ex:  # noqa: BLE001
            return fail(-32000, f"{type(ex).__name__}: {ex}")
    if method == "resources/read":
        try:
            return ok(read_resource(str(params.get("uri") or ""), call))
        except Exception as ex:  # noqa: BLE001
            return fail(-32000, f"{type(ex).__name__}: {ex}")
    return fail(-32601, f"method not found: {method}")


def _trace(msg: Any, reply: dict[str, Any] | None) -> None:
    """Append the method (and any error) to `GHLAB_MCP_LOG`, for client bug reports.

    Only the method name, the id, and whether we answered with an error: no arguments
    and no results, so the file stays small and carries no binary content.
    """
    path = os.environ.get("GHLAB_MCP_LOG")
    if not path or not isinstance(msg, dict):
        return
    method = msg.get("method") or "<reply>"
    line = f"{method} id={msg.get('id')}"
    if reply is not None and "error" in reply:
        error = reply["error"]
        line += f" -> error {error.get('code')} {error.get('message')}"
    elif reply is not None:
        line += " -> ok"
    with contextlib.suppress(OSError), open(path, "a", encoding="utf-8") as log:
        log.write(line + chr(10))


def _broadcast_cancel(router: Any) -> Callable[[str], None]:
    """Cancel by rid on every configured daemon; the one holding it answers, others refuse.

    The MCP layer forwards calls through the router, so it does not know which project
    served a given call.  Sending to all of them is a handful of local HTTP requests and
    removes the need to thread a routing answer back into the cancel path.
    """

    def send(rid: str) -> None:
        for name in list(getattr(router, "targets", {}) or {}):
            try:
                router.client(name).raw({"cmd": "cancel", "rid": rid})
            except Exception:  # noqa: BLE001 - a down project must not break the cancel
                continue

    return send


def serve(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    call: Callable[..., Any] | None = None,
    cancel: Callable[[str], None] | None = None,
    max_workers: int = 8,
) -> int:
    """Newline-delimited JSON-RPC over stdio, until EOF."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    # MCP is UTF-8 on the wire, in both directions. The stdout half was fixed first
    # (a Windows console default of cp936 raised UnicodeEncodeError the moment a
    # binary contained a non-ASCII string); stdin kept decoding with
    # cp936 + surrogateescape, so a UTF-8 argument such as a CJK `grep` pattern
    # arrived as lone surrogates and killed the reply:
    #   UnicodeEncodeError: 'utf-8' codec can't encode character '\udca6'
    # `errors="replace"` keeps one bad byte from taking the whole session down.
    for stream, errors in ((stdin, "replace"), (stdout, None)):
        # Not every TextIO implements reconfigure (a StringIO in tests does not).
        reconfigure = getattr(stream, "reconfigure", None)
        with contextlib.suppress(Exception):
            if reconfigure is not None:
                kwargs: dict[str, Any] = {"encoding": "utf-8"}
                if errors is not None:
                    kwargs["errors"] = errors
                reconfigure(**kwargs)
    if call is None:
        # One MCP entry serves every configured project: the router picks the
        # daemon from the binary a tool already names, and starts it if it is down.
        router = routing.from_config(start=_start_target, autostart=_autostart_enabled())
        call_fn: Callable[..., Any] = router.call
        if cancel is None:
            cancel = _broadcast_cancel(router)
    else:
        call_fn = call
    calls = _InFlight(cancel)

    # A tools/call can sit in the daemon for a minute (a cold decompile of a big
    # function).  Reading stdin on the same thread would make the whole session
    # deaf for that time: no `notifications/cancelled`, no `ping`, no second query.
    write_lock = threading.Lock()
    slots = threading.BoundedSemaphore(max(1, max_workers))
    workers: list[threading.Thread] = []
    slow = {"tools/call", "prompts/get", "resources/read"}

    def emit(reply: dict[str, Any]) -> None:
        with write_lock:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            stdout.flush()

    def work(msg: dict[str, Any]) -> None:
        try:
            reply = handle(msg, call_fn, calls)
            _trace(msg, reply)
            if reply is not None:
                emit(reply)
        except Exception as ex:  # noqa: BLE001 - one bad call must not end the session
            _trace(msg, None)
            emit(
                {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32603, "message": f"{type(ex).__name__}: {ex}"},
                }
            )
        finally:
            slots.release()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        msg: Any = None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as ex:
            reply: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"parse error: {ex}"},
            }
        else:
            if not isinstance(msg, dict):
                reply = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "invalid request: not an object"},
                }
            elif msg.get("method") in slow and msg.get("id") is not None:
                reply = None  # answered by a worker below
            else:
                # Notifications and cheap requests stay on this thread: they are
                # instantaneous, and keeping them here preserves reply order.
                reply = handle(msg, call_fn, calls)
        if isinstance(msg, dict) and msg.get("method") in slow and msg.get("id") is not None:
            # Queue behind at most max_workers calls; the reader blocks on purpose, so a
            # client that floods us gets backpressure instead of unbounded threads.
            slots.acquire()
            thread = threading.Thread(target=work, args=(msg,), name="ghlab-mcp-call", daemon=True)
            thread.start()
            workers.append(thread)
            continue
        _trace(msg, reply)
        if reply is not None:
            emit(reply)
    # stdin is closed: let running calls finish and answer before the process exits,
    # so a client that closes the pipe after its last request still gets that reply.
    for thread in workers:
        thread.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())
