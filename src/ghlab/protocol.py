"""Wire protocol for ghlab: one JSON object per POST, one JSON object back.

Request  {"cmd": "<name>", ...params}
Success  {"ok": true,  "result": {...}, "ms": 123}
Failure  {"ok": false, "error": "Type: message", "trace": "..."}

This module has no Ghidra dependency so it can be imported (and unit tested)
anywhere.
"""

from __future__ import annotations

import difflib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

DEFAULT_PORT = 8765
DEFAULT_HOST = "127.0.0.1"

# How long a client waits for one call.  Long enough for the slow things that are still
# one call -- a cold daemon spends up to 90s starting Ghidra, a full `analyze` of a
# 350 KB PE about 130s -- and short enough that a wedged daemon is noticed: anything
# that legitimately takes minutes belongs in `ghlab job`, which answers immediately.
DEFAULT_TIMEOUT = 300


class ProtocolError(ValueError):
    """Bad request: unknown command, missing/extra parameter, wrong type."""


def _did_you_mean(given: list[Any], known: Any) -> str:
    """`; did you mean decompile?` — a list of 47 names is noise, one good guess is not."""
    names = list(known)
    hits: list[str] = []
    for item in given:
        if not isinstance(item, str):
            continue
        for hit in difflib.get_close_matches(item, names, n=1, cutoff=0.6):
            if hit not in hits:
                hits.append(hit)
    return f"; did you mean {', '.join(hits)}?" if hits else ""


@dataclass(frozen=True)
class Spec:
    """Declared parameters of one command."""

    name: str
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    summary: str = ""

    def check(self, params: dict[str, Any]) -> dict[str, Any]:
        missing = [k for k in self.required if k not in params]
        if missing:
            raise ProtocolError(f"{self.name}: missing {missing}")
        allowed = set(self.required) | set(self.optional)
        unknown = sorted(k for k in params if k not in allowed)
        if unknown:
            raise ProtocolError(
                f"{self.name}: unknown parameter(s) {unknown}"
                f"{_did_you_mean(unknown, allowed)}; allowed={sorted(allowed)}"
            )
        return dict(params)


_SPECS = [
    Spec("ping", summary="liveness + project info"),
    Spec("binaries", summary="list programs in the project"),
    Spec(
        "import",
        ("path",),
        ("analyze", "base", "language", "cspec", "name", "overwrite", "show_loaders"),
        "import + analyze a binary (optionally at an image base / with a chosen language)",
    ),
    Spec("info", ("binary",), summary="metadata for one program"),
    Spec(
        "analyze",
        ("binary",),
        ("addr", "full"),
        "re-analyze a program: everything, or just these addresses",
    ),
    Spec(
        "functions",
        ("binary",),
        ("match", "limit", "offset", "at", "addr"),
        "list functions, optional regex on name, or the one containing --at ADDR",
    ),
    Spec(
        "decompile",
        ("binary",),
        (
            "targets",
            "target",
            "match",
            "limit",
            "grep",
            "max_lines",
            "include_callees",
            "include_callers",
            "include_code",
            "timeout",
            "refresh",
            "sig",
            "line_from",
            "line_to",
            "context",
        ),
        "decompile one/many functions (sig: signatures only, no decompiler; "
        "line_from/line_to cut one long function, context adds lines around grep hits)",
    ),
    Spec(
        "imports",
        ("binary",),
        ("match", "query", "group", "limit"),
        "imports with caller counts and risk group",
    ),
    Spec(
        "exports",
        ("binary",),
        ("match", "query", "limit"),
        "exported entries (PE exports / ELF .dynsym) with demangled names",
    ),
    Spec(
        "strings",
        ("binary",),
        ("query", "limit", "offset", "refs", "refresh"),
        "search string data (refs: which functions use it)",
    ),
    Spec(
        "symbols",
        ("binary",),
        ("query", "kind", "limit", "offset", "refresh"),
        "search the symbol table (class names, vtable labels, RTTI descriptors, globals)",
    ),
    Spec(
        "vtable",
        ("binary",),
        ("target", "addr", "func", "limit", "matches", "refresh"),
        "dump a vtable's slots with class names (RTTI), or find which tables hold a function",
    ),
    Spec(
        "names",
        ("binary",),
        ("query", "limit", "min_len", "refresh"),
        "method names recovered from assertion strings (Class::Method : failure)",
    ),
    Spec(
        "vtables",
        ("binary",),
        ("class", "func", "limit", "slot", "slots", "min_slots", "refresh"),
        "whole-program vtable index in one scan: RTTI class -> slots, or slot -> classes",
    ),
    Spec(
        "offsets",
        ("binary", "target"),
        ("offset", "limit", "timeout", "debug"),
        "which parameter or local each struct offset belongs to (offsets alone are not facts)",
    ),
    Spec(
        "struct",
        ("binary", "target"),
        ("base", "offset", "name", "types", "fields", "pointer", "create", "limit"),
        "infer a C struct from one function's field accesses (create=yes installs the type)",
    ),
    Spec(
        "structs",
        ("binary",),
        ("query", "limit"),
        "read back the structs actually installed in the program (inverse of struct --create)",
    ),
    Spec(
        "scan",
        ("binary",),
        (
            "offset",
            "hex",
            "range",
            "func",
            "limit",
            "op",
            "stack",
            "imm",
            "writes",
            "sequence",
            "window",
        ),
        "instructions that touch a struct field offset (displacement search), or a masked byte search (`hex` with `??`)",
    ),
    Spec(
        "xrefs",
        ("binary",),
        ("target", "targets", "limit"),
        "references to address/function (rows carry the source memory block)",
    ),
    Spec("bytes", ("binary", "addr"), ("size",), "raw memory bytes as hex+ascii"),
    Spec("disasm", ("binary",), ("target", "addr", "count"), "instructions as the listing renders them"),
    Spec("rename", ("binary", "target", "new"), summary="rename a function"),
    Spec(
        "set_var",
        ("binary", "target", "old", "new"),
        ("timeout",),
        "rename a decompiler local/parameter inside one function",
    ),
    Spec("comment", ("binary", "target", "text"), ("type",), "set a listing/decompiler comment"),
    Spec(
        "graph",
        ("binary", "target"),
        ("direction", "depth", "limit", "format", "out"),
        "call tree, optionally rendered as dot/mermaid/svg",
    ),
    Spec(
        "digest",
        ("binary",),
        ("top", "strings"),
        "one-shot triage: entry chain, risk-grouped imports, API combos, strings, hubs, sizes",
    ),
    Spec(
        "index",
        ("binary",),
        ("refresh",),
        "build or reuse the persistent per-function fact index",
    ),
    Spec(
        "search",
        ("regex",),
        ("binary", "limit", "refresh", "context"),
        "grep the decompiled source of a whole program (built and cached once)",
    ),
    Spec(
        "find",
        ("binary",),
        ("import", "string", "calls", "limit", "any"),
        "locate candidate functions by imports/strings/calls instead of by name",
    ),
    Spec(
        "diff",
        ("a", "b"),
        ("match", "limit", "min_score", "detail", "semantic"),
        "compare two programs: added/removed/changed functions and sections",
    ),
    Spec(
        "emulate",
        ("binary", "target"),
        ("args", "max_insns", "ms", "dump", "buffer", "seed", "stub", "breaks"),
        "run one function on the P-code emulator: seeded args, tracked writes, return value; "
        "`breaks` stops before an instruction and reports registers",
    ),
    Spec(
        "decrypt",
        (),
        ("binary", "addr", "len", "hex", "ciphers", "min_printable", "limit"),
        "break a blob: xor/add/rot/utf16/base64 candidates ranked by printability",
    ),
    Spec(
        "patch",
        ("binary", "addr"),
        ("bytes", "nop", "expect"),
        "overwrite bytes at an address (hex or --nop), optionally verifying the old bytes; "
        "the original bytes are kept",
    ),
    Spec(
        "revert",
        ("binary",),
        ("addr", "all", "force"),
        "put back the bytes a `patch` overwrote (one address, or `all` newest-first)",
    ),
    Spec(
        "set_type",
        ("binary", "target", "decl"),
        (),
        "apply a prototype ('int f(char *s, unsigned n)') or a data type ('char[64]', 'void*')",
    ),
    Spec(
        "bookmark",
        ("binary",),
        ("action", "addr", "target", "type", "category", "comment", "limit"),
        "add/list/remove Ghidra bookmarks so findings are visible in the GUI",
    ),
    Spec(
        "note",
        ("binary",),
        ("text", "at", "addr", "tag", "assert", "delete"),
        "append a durable finding (JSON on disk + bookmark), with claims",
    ),
    Spec(
        "verify",
        ("binary",),
        ("id",),
        "re-run the claims of stored findings and report pass/fail",
    ),
    Spec(
        "map",
        ("binary",),
        ("from", "op", "grep", "limit", "hits"),
        "run one operation over a set of functions, return only the matches",
    ),
    Spec(
        "types",
        ("binary", "from"),
        ("dry_run",),
        "bulk-apply a signature/type map file (JSON or `target = decl` text)",
    ),
    Spec(
        "pdb",
        ("binary", "file"),
        ("untrusted",),
        "apply a matching PDB (symbols and types) via Ghidra's PdbUniversalAnalyzer",
    ),
    Spec(
        "fid",
        (),
        ("binary", "list", "limit"),
        "name library functions with FunctionID (.fidb); list=yes shows the databases",
    ),
    Spec(
        "notes",
        (),
        ("binary", "tag", "at", "query", "limit"),
        "list stored findings with optional filters (no binary: every program)",
    ),
    Spec(
        "family",
        (),
        ("binary", "min_score", "limit"),
        "cross-sample report for one family: per-program profile, shared evidence, notes",
    ),
    Spec("overview", summary="one line per program: size, facts, notes, last change"),
    Spec(
        "job",
        (),
        ("run", "binary", "args", "list", "id", "wait"),
        "run a command in the background; list=yes reports the queue, id=<job> one result",
    ),
    Spec(
        "cancel",
        (),
        ("id", "all", "rid"),
        "stop a running/queued job (id/all) or one in-flight request (rid); "
        "Ghidra checks its monitor between steps",
    ),
    Spec(
        "audit",
        (),
        ("binary",),
        "re-check every stored claim in the project; list what no longer holds",
    ),
    Spec(
        "journal",
        (),
        ("binary", "op", "since", "limit"),
        "mutation log: what was renamed, patched, typed or noted, and when",
    ),
    Spec(
        "report",
        ("binary",),
        ("top",),
        "markdown report: digest + findings",
    ),
    Spec(
        "cross_xref",
        ("query",),
        ("binary", "limit"),
        "search a string/import across every program in the project",
    ),
    Spec(
        "slice",
        ("binary", "to"),
        ("from", "depth", "limit", "code", "direction"),
        "shortest call path that reaches an import or function (direction=forward: "
        "what this function can reach)",
    ),
    Spec(
        "similar",
        ("binary", "target"),
        ("against", "limit", "min_score"),
        "rank functions of another program by fingerprint similarity",
    ),
    Spec(
        "campaign",
        (),
        ("binary", "min_score", "limit"),
        "cluster all programs by shared imports/strings (family triage)",
    ),
]
SPECS: dict[str, Spec] = {s.name: s for s in _SPECS}
COMMAND_NAMES = sorted(SPECS)


def validate(request: dict[str, Any]) -> tuple[Spec, dict[str, Any]]:
    if not isinstance(request, dict):
        raise ProtocolError("request must be a JSON object")
    cmd = request.get("cmd")
    if not isinstance(cmd, str) or cmd not in SPECS:
        raise ProtocolError(
            f"unknown cmd {cmd!r}{_did_you_mean([cmd] if isinstance(cmd, str) else [], SPECS)}"
            "; `GET /` on the daemon lists every command with its parameters"
        )
    params = {k: v for k, v in request.items() if k != "cmd"}
    return SPECS[cmd], SPECS[cmd].check(params)


@dataclass
class Ok:
    result: Any
    ms: int = 0
    rid: str = ""
    ok: bool = field(default=True, init=False)

    def to_bytes(self) -> bytes:
        body: dict[str, Any] = {"ok": True, "ms": self.ms, "result": self.result}
        if self.rid:  # omitted when nobody asked, so old payloads stay byte-identical
            body["rid"] = self.rid
        return json.dumps(body, ensure_ascii=False).encode()


@dataclass
class Err:
    error: str
    trace: str = ""
    rid: str = ""
    ok: bool = field(default=False, init=False)

    def to_bytes(self) -> bytes:
        body: dict[str, Any] = {"ok": False, "error": self.error, "trace": self.trace}
        if self.rid:
            body["rid"] = self.rid
        return json.dumps(body, ensure_ascii=False).encode()


Handler = Callable[[dict[str, Any]], Any]
