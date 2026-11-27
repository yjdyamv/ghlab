"""`ghlab` command line: daemon lifecycle plus one-shot queries."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, NoReturn

from . import __version__, config, mcpconfig, session
from .client import Client, RemoteError
from .config import (  # noqa: F401 - re-exported for callers and tests
    config_path,
    default_port,
    default_project,
    default_project_dir,
    default_project_name,
    discover_projects,
    focus_path,
    ghidra_dir,
    load_config,
    projects,
    read_focus,
    register_project,
    remove_project,
    save_config,
    write_focus,
)
from .protocol import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_TIMEOUT
from .router import RouteError, from_config

REPO = Path(__file__).resolve().parents[2]
LOGDIR = Path(os.environ.get("GHLAB_LOG_DIR") or (Path.home() / "re" / "logs"))


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def _int_arg(text: str) -> int:
    """Count/size arguments accept the spellings agents actually type (`0x120`, `1_024`).

    Every address in this tool is hex, so `--size 0x120` was the obvious next
    keystroke and `argparse` rejected it with "invalid int value".
    """
    raw = str(text).strip().replace("_", "")
    try:
        return int(raw, 0)
    except ValueError:
        pass
    try:
        return int(raw, 10)
    except ValueError as ex:
        raise argparse.ArgumentTypeError(f"invalid int value: {text!r}") from ex


# ------------------------------------------------------------------ formatting


def fmt_binaries(r: dict[str, Any]) -> str:
    names = r.get("binaries") or []
    return "\n".join(names) if names else "(project is empty — use `ghlab import PATH`)"


def fmt_analyze(r: dict[str, Any]) -> str:
    if r["mode"] == "full":
        return (
            f"# full analysis of {r['binary']}: {r['functions']} function(s) "
            f"({r['elapsed_ms']}ms, {r['saved_via']})"
        )
    out = [
        f"# targeted analysis of {r['binary']}: {r['functions']} function(s) "
        f"({r['elapsed_ms']}ms, {r['saved_via']})"
    ]
    for row in r["addresses"]:
        state = []
        if row["disassembled"]:
            state.append("disassembled")
        if row["created"]:
            state.append("function created")
        out.append(
            f"  {row['addr']}  {row['function'] or '-'}  [{', '.join(state) or 'unchanged'}]"
        )
    return "\n".join(out)


def fmt_info(r: dict[str, Any]) -> str:
    keys = (
        "name",
        "executable_path",
        "language",
        "compiler",
        "image_base",
        "md5",
        "functions",
        "symbols",
    )
    lines = [f"{k:15} {r.get(k)}" for k in keys]
    lines.append(f"{'memory_blocks':15} {', '.join(r.get('memory_blocks') or [])}")
    return "\n".join(lines)


def fmt_functions(r: dict[str, Any]) -> str:
    rows = [f"{f['addr']}  {f['size']:>6}  {f['name']}" for f in r.get("functions") or []]
    if r.get("addr"):
        if not rows:
            return f"# {r['addr']}: {r.get('note') or 'no function contains it'}"
        return "\n".join([f"# {r['addr']} is inside {rows[0].split()[-1]}", *rows])
    head = f"# {r.get('matched')} matched, showing {len(rows)}"
    if r.get("truncated"):
        head += "  [truncated; raise -n]"
    return "\n".join([head, *rows])


def fmt_decompile(r: dict[str, Any]) -> str:
    if not r.get("results"):
        return "(no function matched; widen -m/-g or raise -n)"
    out = []
    for item in r.get("results") or []:
        if "error" in item:
            # an empty message used to fall through to the "name" key and crash the CLI
            # client with KeyError on a real daemon that had refused the decompile
            out.append(f"!! {item.get('target')}: {item.get('error') or '(no message)'}")
            continue
        if item.get("signature") and "lines" not in item:
            out.append(f"  {item['addr']}  {item['size']:>6}b  {item['signature']}")
            continue
        out.append(
            f"== {item['name']} @ {item['addr']}  ({item['lines']} lines)  {item['prototype']}"
        )
        if item.get("grep_hits") is not None:
            out.append(f"   match: {item['grep_hits']} line(s)")
            for hit in item.get("hits") or []:
                out.append(f"   L{hit['line']:<4} {hit['text']}")
        if item.get("code"):
            out.append(item["code"].rstrip())
        for key in ("callees", "callers"):
            if item.get(key):
                out.append(f"   {key}: {', '.join(item[key])}")
    return "\n".join(out)


def fmt_import(r: dict[str, Any]) -> str:
    if r.get("load_specs") is not None:
        rows = r["load_specs"]
        out = [f"== {r['path']} : {len(rows)} load spec(s)"]
        # a plain PE matched 274 specs, most of them the binary loader's "maybe it is
        # raw bytes at another language" fallbacks; eight rows is what a person reads
        for row in rows[:8]:
            out.append(f"   {row['loader']:<18} {row['language']:<28} {row['cspec']}")
        if len(rows) > 8:
            out.append(f"   ... {len(rows) - 8} more (pick one with --language LANG --cspec CS)")
        if not rows:
            out.append("   (no loader recognised this file)")
        return chr(10).join(out)
    if r.get("already_present"):
        return f"{r['binary']} is already in the project (pass --overwrite to replace it)"
    bits = [f"imported {r['binary']}"]
    if r.get("language"):
        bits.append(f"{r['language']}:{r['cspec']}")
    if r.get("image_base"):
        bits.append(f"base {r['image_base']}")
    bits.append("analyzed" if r.get("analyzed") else "not analyzed (run `ghlab analyze`)")
    return "  ".join(bits)


def fmt_imports(r: dict[str, Any]) -> str:
    groups = ", ".join(f"{k} {v}" for k, v in r["groups"].items()) or "-"
    out = [
        f"# {r['total']} import(s), {r['with_callers']} with callers  "
        f"({r['elapsed_ms']}ms)  groups: {groups}"
    ]
    for imp in r["imports"]:
        risk = f" [{imp['risk']}]" if imp["risk"] else ""
        top = ", ".join(f"{c['function']} ({c['size']}b)" for c in imp["top"]) or "-"
        out.append(f"  {imp['name']:<34} {imp['lib']:<10} callers {imp['callers']:>3}{risk}  {top}")
    return chr(10).join(out)


def fmt_exports(r: dict[str, Any]) -> str:
    rows = r.get("exports") or []
    out = [
        f"# {r['total']} export(s), {r['demangled']} demangled  ({r['elapsed_ms']}ms)"
        + ("  [truncated]" if r.get("truncated") else "")
    ]
    if not rows:
        out.append("  (this binary exports nothing)")
        return chr(10).join(out)
    for row in rows:
        readable = row.get("demangled")
        name = row["name"]
        out.append(f"  {row['addr']:<12} {readable or name}")
        if readable:
            out.append(f"  {'':<12} {name}")
    return chr(10).join(out)


def fmt_symbols(r: dict[str, Any]) -> str:
    out = [f"# {r['matched']} of {r['total']} symbol(s) matched  ({r['elapsed_ms']}ms)"]
    if not r.get("symbols"):
        out.append("  (nothing matched; try `-q vftable` or a wider regex)")
    for row in r.get("symbols") or []:
        label = row.get("full") or row["name"]
        out.append(f"  {row['addr']:<12} {row['kind']:<12} {label}")
        if row.get("demangled"):
            out.append(f"  {'':<12} {'':<12} {row['demangled']}")
    return chr(10).join(out)


def fmt_vtable(r: dict[str, Any]) -> str:
    if r.get("mode") == "reverse":
        fn = r.get("function") or {}
        out = [f"# {r['count']} table(s) hold {fn.get('name')} ({fn.get('addr')})"]
        for t in r.get("tables") or []:
            cls = (t.get("rtti") or {}).get("class")
            tail = f"  [{cls}]" if cls else ""
            out.append(f"  {t['vtable']:<12} slot {t['slot']:<3} {t['symbol'] or '-'}{tail}")
        return chr(10).join(out)
    out = [f"# {r['count']} of {r['matched']} vtable(s)  ({r['elapsed_ms']}ms)"]
    if not r.get("tables"):
        out.append("  (nothing matched; `symbols -q vftable` lists what is named)")
    for t in r.get("tables") or []:
        rtti = t.get("rtti") or {}
        head = f"  {t['vtable']}  {t['symbol'] or '-'}"
        if rtti.get("class"):
            head += f"  [{rtti['class']}]"
        out.append(head)
        if rtti.get("raw"):
            out.append(f"    rtti {rtti['raw']}")
        for s in t.get("slots") or []:
            mark = "unmapped" if s.get("unmapped") else ("pure" if s.get("pure") else ("stub" if s.get("stub") else ""))
            name = s.get("name") or (s.get("addr") or "-")
            out.append(f"    {s['offset']:>5} {str(s.get('addr') or '-'):<12} {name} {mark}".rstrip())
    return chr(10).join(out)


def fmt_vtables(r: dict[str, Any]) -> str:
    if r.get("mode") == "slot":
        out = [
            f"# slot {r['slot']}: {r['implementations']} implementation(s) "
            f"across {r['tables_scanned']} table(s)"
        ]
        if not r.get("impls"):
            out.append("  (no table has a function in this slot: check the offset, or --min-slots)")
        for i in r.get("impls") or []:
            size = f"{i['size']}B" if i.get("size") else "-"
            by = ", ".join((i.get("examples") or [])[:2]) or "-"
            out.append(
                f"  {i['addr']:<12} {size:>6}  x{i['tables']:<4} {i.get('name') or '-':<18} {by}"
            )
        return chr(10).join(out)
    if r.get("mode") == "func":
        fn = r.get("function") or {}
        out = [f"# {r['count']} table(s) hold {fn.get('name')} ({fn.get('addr')})"]
        if not r.get("tables"):
            out.append("  (no vtable slot holds it: a free function, or the index is stale)")
        for t in r.get("tables") or []:
            tail = f"  [{t['class']}]" if t.get("class") else ""
            out.append(f"  {t['vtable']:<12} slot {t['slot']:<3} {t['symbol'] or '-'}{tail}")
        return chr(10).join(out)
    state = "cached" if r.get("cached") else "built"
    out = [
        f"# {r.get('matched', r['total'])} of {r['total']} vtable(s), "
        f"{r['classes']} with RTTI ({state}, {r['elapsed_ms']}ms)"
    ]
    if not r.get("tables"):
        out.append("  (no table matched; `vtables -c TypoLib` narrows by class)")
    for t in r.get("tables") or []:
        out.append(
            f"  {t['vtable']}  {str(t.get('size', 0)):>3} slots  {t['class'] or t['symbol'] or '-'}"
        )
        for s in t.get("slots") or []:
            mark = "pure" if s.get("pure") else ("stub" if s.get("stub") else "")
            name = s.get("name") or (s.get("addr") or "-")
            out.append(
                f"    {s['offset']:>5} {str(s.get('addr') or '-'):<12} {name} {mark}".rstrip()
            )
    return chr(10).join(out)


def fmt_names(r: dict[str, Any]) -> str:
    state = "cached" if r.get("cached") else "built"
    out = [
        f"== {r['binary']} : {r['count']} name(s) from assertion strings "
        f"({state}, {r['elapsed_ms']}ms)"
    ]
    rows = r.get("names") or []
    if not rows:
        out.append("   (no assertion string matched)")
        return chr(10).join(out)
    if r["matched"] > len(rows):
        out[0] += f"  [showing {len(rows)} of {r['matched']}]"
    for row in rows:
        fns = ", ".join(row["functions"][:3]) or "?"
        out.append(f"  {row['name']:<48} {fns}")
    return chr(10).join(out)


def fmt_offsets(r: dict[str, Any]) -> str:
    head = (
        f"== {r['binary']} {r['function']} : {r.get('prototype') or '-'} ({r.get('elapsed_ms')}ms)"
    )
    if r.get("error"):
        return head + chr(10) + f"   decompiler said: {r['error']}"
    rows = r.get("accesses") or []
    if not rows:
        out = [head, "   (no [base + constant] access)"]
        return chr(10).join(out)
    out = [head]
    current = None
    for row in rows:
        if row["base"] != current:
            current = row["base"]
            kind = "param" if row["kind"] == "param" else "local"
            out.append(f"   {current} ({kind})")
        out.append(f"      {row['offset']:>8}  x{row['count']}")
    if r.get("truncated"):
        out.append("   [truncated]")
    return chr(10).join(out)


def _fmt_hex_scan(r: dict[str, Any]) -> str:
    matches = r.get("matches") or []
    out = [
        f"== {r['binary']} : {r['hex']}  {len(matches)} match(es) in "
        f"{r['blocks_scanned']} block(s) ({r['elapsed_ms']}ms)"
    ]
    if not matches:
        out.append("   (pattern not found)")
        return chr(10).join(out)
    for m in matches:
        fn = m.get("function") or "-"
        out.append(f"   {m['addr']}  {m['block'] or '-':<14} {fn:<24} {m['bytes']}")
    if r.get("truncated"):
        out.append("   [truncated; raise -n]")
    return chr(10).join(out)


def fmt_struct(r: dict[str, Any]) -> str:
    head = (
        f"== {r['binary']} {r['function']} ({r.get('elapsed_ms')}ms)"
        f"  base {r.get('base')}  {r.get('accesses')} access(es)"
    )
    out = [head]
    if r.get("bases"):
        ranked = ", ".join(f"{n} x{c}" for n, c in r["bases"].items())
        out.append(f"   bases: {ranked}")
    out.extend(str(r.get("decl") or "").split(chr(10)))
    if r.get("created"):
        out.append(f"   installed as {r['created']} (saved via {r.get('saved_via')})")
        # the bare name, not `struct X *`: Ghidra's C parser answers `Can't resolve
        # datatype: struct FUN_..._t *` for a type that lives in the DataTypeManager
        out.append(
            f'   apply it with: ghlab set-type {r["binary"]} {r["function"]} "int f({r["name"]} *p)"'
        )
    elif r.get("fields"):
        out.append("   pass --create to install this type in the program")
    return chr(10).join(out)


def fmt_fid(r: dict[str, Any]) -> str:
    if "libraries" in r and "analyzer" not in r:
        lines = [f"== FunctionID databases: {r['count']}"]
        if r.get("folder"):
            lines.append(f"   searched: {r['folder']}")
        lines.extend(f"   {path}" for path in r["libraries"])
        if not r["count"]:
            lines.append(
                "   none yet -- drop a .fidb into the folder above, then `ghlab fid <binary>`"
            )
        return chr(10).join(lines)
    out = [
        f"== {r['binary']}  {r['renamed']} of {r['scanned']} function(s) named"
        f"  ({len(r.get('libraries') or [])} database(s), {r.get('analyzer')}, {r.get('elapsed_ms')}ms)"
    ]
    for row in r.get("functions") or []:
        out.append(f"   {row['addr']}  {row['now']}   (was {row['was']})")
    if r.get("truncated"):
        out.append("   [truncated; raise -n]")
    if r.get("saved_via"):
        out.append(f"   saved via {r['saved_via']}")
    return chr(10).join(out)


def fmt_scan(r: dict[str, Any]) -> str:
    if "matches" in r:
        return _fmt_hex_scan(r)
    out = [
        f"== {r['binary']} : {r['scanned']} instruction(s) scanned for {r['pattern']} "
        f"({r['elapsed_ms']}ms)"
    ]
    sites = r.get("sites") or []
    if not sites:
        out.append(
            "   (no instruction touches this offset)"
            if r.get("offset")
            else "   (no instruction has this immediate)"
        )
        return chr(10).join(out)
    out.append(f"   {len(sites)} hit(s)" + ("  [truncated]" if r.get("truncated") else ""))
    filters = []
    if r.get("imm"):
        filters.append(f"imm {r['imm']}")
    if r.get("writes_only"):
        filters.append("writes only")
    if filters:
        out[0] += "  [" + ", ".join(filters) + "]"
    for s in sites:
        out.append(f"   {s['addr']}  {s['function'] or '-':<24} {s['text']}")
        for extra in (s.get("sequence") or [])[1:]:
            out.append(f"   {'':<12}  {'':<24} {extra}")
    return chr(10).join(out)


def fmt_strings(r: dict[str, Any]) -> str:
    body = []
    for s in r.get("strings") or []:
        fns = s.get("functions")
        where = ""
        if fns:
            where = "  <- " + ", ".join(f"{f['function']} ({f['size']}b)" for f in fns)
        elif fns == []:
            where = "  <- (unreferenced)"
        body.append(f"{s['addr']}  {s['value']}{where}")
    head = f"# {r.get('matched')} match(es), {r.get('defined_data_scanned')} data items scanned"
    if r.get("by_function"):
        head += "\n# busiest: " + ", ".join(
            f"{f['function']} ({f['strings']})" for f in r["by_function"][:5]
        )
    return "\n".join([head, *body])


def fmt_xrefs(r: dict[str, Any]) -> str:
    out = []
    for item in r.get("results") or []:
        out.append(f"== {item['target']} @ {item['addr']}: {len(item['xrefs'])} xref(s)")
        for x in item["xrefs"]:
            tag = x.get("block")
            tail = f" [{tag}]" if tag and tag not in (".text",) else ""
            out.append(f"   {x['from']}  {x['type']:<16} {x['in_function'] or '-'}{tail}")
    return "\n".join(out)


def fmt_graph(r: dict[str, Any]) -> str:
    if r.get("path"):
        return f"{r.get('format')} graph written to {r['path']} ({r.get('bytes')} bytes)"
    if r.get("rendered"):
        return r["rendered"]
    out = [
        f"# {r['direction']} {r['root']}: {len(r.get('nodes') or [])} node(s)",
    ]
    for e in r.get("edges") or []:
        out.append(f"   {e['from']} -> {e['to']}")
    return "\n".join(out)


def fmt_diff(r: dict[str, Any]) -> str:
    s = r["summary"]
    by = ", ".join(f"{k}:{v}" for k, v in sorted((s.get("by") or {}).items()))
    sec = r.get("sections") or {}
    out = [
        f"== {r['a']['binary']} -> {r['b']['binary']}  "
        f"{r['a']['functions']} -> {r['b']['functions']} functions  ({r['elapsed_ms']}ms)",
        f"   md5 {r['a']['md5'][:12]} -> {r['b']['md5'][:12]}",
        f"   matched {s['matched']} (identical {s['identical']}, changed {s['changed']}) "
        f"| only-a {s['removed']} | only-b {s['added']}  [{by}]",
        "   sections  changed:"
        f" {', '.join(sec.get('changed') or []) or '-'}"
        f"  added: {', '.join(sec.get('added') or []) or '-'}"
        f"  removed: {', '.join(sec.get('removed') or []) or '-'}",
    ]
    if r.get("changed"):
        out.append("changed")
    for c in r.get("changed") or []:
        d = c["delta"]
        sign = d["size"][1] - d["size"][0]
        out.append(
            f"   {c['a']['addr']} {c['a']['name']}  {d['size'][0]}b -> {d['size'][1]}b "
            f"({sign:+d})  insns {d['insns'][0]}->{d['insns'][1]} "
            f"blocks {d['blocks'][0]}->{d['blocks'][1]}  [{c['matched_by']} {c['score']}]"
        )
        if c["a"]["name"] != c["b"]["name"]:
            out.append(f"     renamed -> {c['b']['name']}")
        for key, label in (
            ("strings_added", "strings +"),
            ("strings_removed", "strings -"),
            ("imports_added", "imports +"),
            ("imports_removed", "imports -"),
            ("consts_added", "consts +"),
            ("consts_removed", "consts -"),
        ):
            vals = d.get(key) or []
            if vals:
                out.append(f"     {label}{len(vals):>2}: {', '.join(vals)}")
        for line in c.get("disasm") or []:
            out.append(f"     {line}")
        if c.get("disasm_error"):
            out.append(f"     (disassembly diff failed: {c['disasm_error']})")
    if r.get("added"):
        out.append("only in " + r["b"]["binary"])
        for f in r["added"]:
            out.append(f"   + {f['addr']}  {f['name']}  ({f['size']}b)")
    if r.get("removed"):
        out.append("only in " + r["a"]["binary"])
        for f in r["removed"]:
            out.append(f"   - {f['addr']}  {f['name']}  ({f['size']}b)")
    if not (r.get("changed") or r.get("added") or r.get("removed")):
        out.append("   (no functional difference found)")
    if r.get("note"):
        out.append(f"!! {r['note']}")
    sem = r.get("semantic")
    if sem:
        out.extend(_semantic_lines(sem))
    return "\n".join(out)


def _semantic_lines(sem: dict[str, Any]) -> list[str]:
    """Render the "what is this binary made of" half of `diff --semantic`."""
    out = ["semantic"]
    imp = sem.get("imports") or {}
    counts = imp.get("counts") or {}
    if counts.get("added") or counts.get("removed"):
        out.append(f"   imports +{counts.get('added', 0)} -{counts.get('removed', 0)}")
        for name in imp.get("added") or []:
            out.append(f"     api + {name}")
        for name in imp.get("removed") or []:
            out.append(f"     api - {name}")
        risk = imp.get("by_risk") or {}
        hot = [
            f"{g} +{v.get('added', 0)} -{v.get('removed', 0)}"
            for g, v in sorted(risk.items())
            if v.get("added") or v.get("removed")
        ]
        if hot:
            out.append(f"     by risk: {'; '.join(hot)}")
    else:
        out.append("   imports unchanged")
    st = sem.get("strings") or {}
    st_counts = st.get("counts") or {}
    out.append(f"   strings +{st_counts.get('added', 0)} -{st_counts.get('removed', 0)}")
    for text in st.get("added") or []:
        out.append(f"     text + {text[:96]}")
    for text in st.get("removed") or []:
        out.append(f"     text - {text[:96]}")
    con = sem.get("constants") or {}
    con_counts = con.get("counts") or {}
    if con_counts.get("added") or con_counts.get("removed"):
        out.append(f"   constants +{con_counts.get('added', 0)} -{con_counts.get('removed', 0)}")
        for value in con.get("added") or []:
            out.append(f"     const + {value}")
        for value in con.get("removed") or []:
            out.append(f"     const - {value}")
    if sem.get("truncated"):
        out.append("   (lists capped; counts above are the true totals)")
    return out


def fmt_decrypt(r: dict[str, Any]) -> str:
    out = [
        f"# {r['source']}  {r['size']} byte(s)  ciphers: {', '.join(r['ciphers'])}"
        f"  ({r['elapsed_ms']}ms)",
        f"   hex       {r['hex'][:96]}{'...' if len(r['hex']) > 96 else ''}",
    ]
    if not r.get("candidates"):
        out.append("   no candidate passed the printability floor (try --min-printable 0.6)")
    for c in r.get("candidates") or []:
        out.append(f"   [{c['cipher']} {c['key']}] printable {c['printable']} score {c['score']}")
        out.append(f"     {c['text']}")
    return "\n".join(out)


def fmt_emulate(r: dict[str, Any]) -> str:
    args = "  ".join(
        f"{a['kind']}:{a.get('value')}" + (f"@{a['addr']}" if a.get("addr") else "")
        for a in r.get("args") or []
    )
    out = [
        f"# {r['function']} @ {r['entry']}  {r['arch']}  ({r['insns']} insns, "
        f"{r['elapsed_ms']}ms, stop={r['stop']})",
        f"   prototype {r['prototype']}",
    ]
    if args:
        out.append(f"   args      {args}")
    if r.get("stop") == "breakpoint":
        regs = r.get("regs") or {}
        if regs:
            pairs = [f"{k}={v}" for k, v in regs.items()]
            for i in range(0, len(pairs), 6):
                label = "regs     " if i == 0 else "         "
                out.append(f"   {label}" + "  ".join(pairs[i : i + 6]))
    else:
        out.append(f"   return    {r['ret']['rax_hex']} ({r['ret']['rax']})")
    if r.get("stubs"):
        seen: dict[str, int] = {}
        for s in r["stubs"]:
            seen[s["fn"]] = seen.get(s["fn"], 0) + 1
        summary = ", ".join(f"{k} x{v}" for k, v in sorted(seen.items()))
        out.append(f"   stubs     {len(r['stubs'])} external call(s) answered: {summary}")
    wr = r.get("writes") or {}
    out.append(f"   writes    {wr.get('tracked', 0)} byte(s)")
    for w in wr.get("ranges") or []:
        out.append(f"     {w['addr']}  {w['size']}b  {w['hex'][:64]}")
        if w.get("ascii"):
            out.append(f"       |{w['ascii']}|")
    buf = r.get("buffer")
    for d in r.get("dump") or []:
        label = "buffer" if buf and d["addr"] == buf["addr"] else "dump"
        out.append(f"   {label} {d['addr']} {d['size']}b")
        out.append(_hexblock(d["hex"], d["ascii"]))
    if r.get("skips"):
        ops = Counter(s["op"] for s in r["skips"])
        out.append(
            "   skipped   "
            + ", ".join(f"{k}x{v}" for k, v in sorted(ops.items()))
            + " instruction(s) (p-code op not emulated)"
        )
    f = r.get("fault")
    if f:
        out.append(
            f"   !! fault at {f['pc']} ({'mapped' if f['mapped'] else 'unmapped'}) "
            f"after call to {f.get('callee') or '?'} at {f['call_site']}"
        )
        out.append(f"      {f['error']}")
        if f.get("on_instruction") is False:
            out.append(
                "      note: PC is not on a decoded instruction — a stubbed call returned 0 "
                "and the code branched on it; give inputs with --arg or expect the fault"
            )
    return "\n".join(out)


def _hexblock(hexstr: str, ascii_: str, width: int = 16) -> str:
    data = bytes.fromhex(hexstr)
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        text = ascii_[off : off + width]
        lines.append(f"     {off:04x}  {hexpart}  |{text}|")
    return "\n".join(lines)


def fmt_ping(r: dict[str, Any]) -> str:
    # `ping` (the daemon command) carries no pid/uptime; GET / does
    bits = [f"# {r.get('service') or 'ghlab'} up"]
    if r.get("uptime_s") is not None:
        bits.append(f"{r['uptime_s']}s")
    if r.get("pid"):
        bits.append(f"pid {r['pid']}")
    if r.get("project"):
        bits.append(str(r["project"]))
    head = "  ".join(bits)
    if r.get("readonly"):
        head += "  [read-only]"
    out = [head]
    loaded = r.get("loaded") or []
    out.append(
        f"  {r.get('binaries', 0)} program(s), {len(loaded)} open: "
        + (", ".join(loaded[:8]) + (" ..." if len(loaded) > 8 else "") if loaded else "-")
    )
    busy = r.get("busy") or {}
    if busy:
        out.append(f"  busy: {busy.get('cmd')} for {busy.get('elapsed_s', '?')}s")
    return chr(10).join(out)


def fmt_bytes(r: dict[str, Any]) -> str:
    out = [f"== {r.get('addr')}  {r.get('size', 0)} byte(s)"]
    if r.get("truncated"):
        out.append("   (cut at the end of the block; ask for fewer bytes or another address)")
    out.append(_hexblock(str(r.get("hex") or ""), str(r.get("ascii") or "")))
    return chr(10).join(out)


def fmt_disasm(r: dict[str, Any]) -> str:
    out = [f"== {r.get('addr')}  {r.get('count', 0)} instruction(s)"]
    for ins in r.get("instructions") or []:
        out.append(
            f"  {ins.get('addr')}  {str(ins.get('bytes') or ''):<18s} {ins.get('text')}"
        )
    return chr(10).join(out)


def fmt_rename(r: dict[str, Any]) -> str:
    was = r.get("was") or r.get("old")
    if was:
        return f"renamed {r.get('addr')}: {was} -> {r.get('renamed')}"
    return f"renamed {r.get('addr')} -> {r.get('renamed')}"


def fmt_comment(r: dict[str, Any]) -> str:
    text = str(r.get("text") or r.get("comment") or "")
    preview = text if len(text) <= 90 else text[:87] + "..."
    return f"comment @ {r.get('addr')} ({r.get('type') or 'plate'}): {preview}"


def fmt_index(r: dict[str, Any]) -> str:
    state = "cached" if r["cached"] else "built"
    out = [
        f"{r['binary']}: {r['functions']} functions, {r['strings']} string refs, "
        f"{r['imports']} imports ({state}, {r['elapsed_ms']}ms, {r['bytes'] // 1024} KiB)"
    ]
    if r.get("built_at"):
        out.append(f"  built_at {r['built_at']}")
    out.append(f"  {r['path']}")
    return chr(10).join(out)


def fmt_find(r: dict[str, Any]) -> str:
    filters = " ".join(f"{k}={v}" for k, v in (r.get("filters") or {}).items())
    out = [f"# {r.get('candidates')} candidate(s) mode={r.get('mode')} {filters}"]
    if not r.get("functions"):
        out.append("   (nothing matched; loosen the patterns or use --any)")
    for f in r.get("functions") or []:
        why = " | ".join(f"{k}: {', '.join(v)}" for k, v in (f.get("matched") or {}).items())
        out.append(f"   {f['addr']}  {f['size']:>5}b  {f['name']:<28} {why}")
    return "\n".join(out)


def fmt_digest(r: dict[str, Any]) -> str:
    imp = r.get("imports") or {}
    st = r.get("strings") or {}
    chain = " -> ".join(f"{c['name']}@{c['addr']}" for c in r.get("entry") or [])
    libs_all = list((imp.get("libs") or {}).items())
    libs = ", ".join(f"{k}:{v}" for k, v in libs_all[:5])
    if len(libs_all) > 5:
        libs += f" +{len(libs_all) - 5} libs"
    out = [
        f"== {r['binary']}  {r['language']}  base {r['image_base']}",
        f"   md5 {r['md5']}  compiler {r.get('compiler')}",
        f"   entry {chain or '-'}",
        f"   {r.get('functions')} functions | {st.get('total', 0)} strings | "
        f"{imp.get('total', 0)} imports ({libs})",
    ]
    combos = r.get("combos") or []
    if combos:
        out.append("combos")
        for c in combos:
            out.append(f"   !! {c['label']}: {', '.join(c['hits'])}")
    groups = imp.get("groups") or {}
    if groups:
        out.append("imports by risk")
        for kind, names in groups.items():
            more = f" +{len(names)}..." if len(names) >= 12 else ""
            out.append(f"   {kind:<9} {', '.join(names[:12])}{more}")
    counts = st.get("counts") or {}
    samples = st.get("samples") or {}
    if counts:
        out.append("strings")
        for kind, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            vals = " | ".join(s["value"] for s in (samples.get(kind) or []))
            out.append(f"   {kind:<8}({n}) {vals}")
    hubs = r.get("hubs") or []
    if hubs:
        out.append("hubs (most callers)")
        for h in hubs:
            out.append(f"   {h['callers']:>3}x  {h['addr']}  {h['name']}  ({h['size']}b)")
    sizes = r.get("sizes") or {}
    if sizes:
        out.append("sizes   " + "  ".join(f"{k}:{v}" for k, v in sizes.items()))
    body = "\n".join(out)
    return f"{body}\n~{len(body) // 4} tokens"


def fmt_patch(r: dict[str, Any]) -> str:
    lines = [
        f"patched {r['size']} byte(s) at {r['addr']}",
        f"  {r['before']} -> {r['after']}",
        f"  saved via {r['saved_via']}",
    ]
    if r.get("reversible"):
        lines.append(
            f"  original kept; `ghlab revert {r.get('binary') or 'BIN'} {r['addr']}` undoes it"
        )
    else:
        lines.append("  [too large to keep the original bytes; this one cannot be reverted]")
    return chr(10).join(lines)


def fmt_revert(r: dict[str, Any]) -> str:
    rows = r.get("reverted") or []
    out = [f"# {len(rows)} patch(es) unwound in {r['binary']}"]
    for row in rows:
        out.append(f"  {row['addr']}  {row['was']} -> {row['restored']}")
    out.append(f"  {r.get('remaining', 0)} recorded patch(es) left")
    return chr(10).join(out)


def fmt_set_type(r: dict[str, Any]) -> str:
    status = "ok   " if r["applied"] else "FAILED"
    if r["kind"] == "signature":
        out = [f"{status} {r['addr']}  {r['prototype']}"]
    else:
        out = [f"{status} {r['addr']}  {r['datatype']} ({r['size']}b)"]
        if r.get("value") is not None:
            out.append(f"  value: {r['value']}")
    if r.get("message") and r["message"] not in ("None", "null"):
        out.append(f"  {r['message']}")
    return "\n".join(out)


def fmt_bookmark(r: dict[str, Any]) -> str:
    if "bookmarks" in r:
        if not r["bookmarks"]:
            return "(no bookmarks)"
        return "\n".join(
            f"  [{b['type']}] {b['addr']}  "
            + (f"{b['category']}: " if b["category"] else "")
            + b["comment"]
            for b in r["bookmarks"]
        )
    if r.get("removed"):
        return f"removed bookmark at {r['addr']} ({r['category']})"
    return f"bookmarked {r['addr']} ({r['type']}, {r['category']})"


def _claim_lines(rows: list[dict[str, Any]], indent: str = "  ") -> list[str]:
    out = []
    for row in rows or []:
        ok = row.get("ok")
        mark = "OK" if ok is True else ("FAIL" if ok is False else "??")
        out.append(f"{indent}[{mark}] {row.get('claim')} - {row.get('detail')}")
    return out


def fmt_note(r: dict[str, Any]) -> str:
    if "deleted" in r:
        return f"deleted note(s) {', '.join(str(i) for i in r['deleted'])}; {r['remaining']} left"
    n = r["note"]
    where = f"{n['addr']} {n.get('function') or ''}".strip() or "(general)"
    out = [
        f"note #{n['id']} [{n['tag']}] {where}",
        f"  {n['text']}",
    ]
    out += _claim_lines(n.get("claims") or [])
    out.append(f"  ({r['total']} total, {r['path']})")
    return "\n".join(out)


def fmt_verify(r: dict[str, Any]) -> str:
    if not r["checked"]:
        return f"(no claims to check; {r['unchecked_notes']} note(s) carry none)"
    head = (
        f"{r['binary']}: {r['status'].upper()} - {r['checked']} finding(s), "
        f"{r['passed']} pass / {r['failed']} fail / {r['unknown']} unknown"
    )
    out = [head]
    for n in r["notes"]:
        where = f"{n.get('addr') or ''} {n.get('function') or ''}".strip() or "(general)"
        out.append(f"  #{n['id']} [{n.get('status')}] {where} - {n.get('text')}")
        out += _claim_lines(n.get("results") or [], "      ")
    if r["failed"]:
        out.append(
            "  a FAIL means the claim no longer holds: re-read the function before trusting it"
        )
    return "\n".join(out)


def fmt_notes(r: dict[str, Any]) -> str:
    if not r["notes"]:
        return f"(no notes matched; {r['total']} stored in {r['path']})"
    out = []
    programs = int(r.get("programs") or 1)
    for n in r["notes"]:
        where = f"{n.get('addr') or ''} {n.get('function') or ''}".strip() or "(general)"
        # finding ids restart per program, so name the program when several are in play
        who = f"{n['binary']} " if programs > 1 and n.get("binary") else ""
        out.append(f"  {who}#{n['id']} [{n['tag']}] {where}\n      {n['text']}")
    tail = f"  ({r['count']} shown / {r['total']} total"
    if programs > 1:
        tail += f" across {programs} program(s)"
    out.append(tail + ")")
    return "\n".join(out)


def fmt_pdb(r: dict[str, Any]) -> str:
    before, after = r["functions_before"], r["functions_after"]
    if not r["applied"]:
        out = [f"PDB refused: {r['file']} (functions unchanged at {before})"]
        text = (r.get("log") or "").strip()
        if text:
            out += [f"  {line}" for line in text.splitlines()[:6]]
        return chr(10).join(out)
    out = [f"applied {r['file']}: functions {before} -> {after} ({r.get('saved_via') or ''})"]
    for line in (r.get("log") or "").strip().splitlines()[:6]:
        out.append(f"  {line}")
    return chr(10).join(out)


def fmt_types(r: dict[str, Any]) -> str:
    if r.get("dry_run"):
        out = [f"{r['planned']} item(s) planned from {r.get('source') or 'map'} (dry run)"]
        for item in r["items"][:40]:
            out.append(f"  {item['kind'][:4]} {item['target']} = {item['decl']}")
        return "\n".join(out)
    out = [
        f"{r['count']} applied / {len(r['failed'])} failed from {r['source']} "
        f"({r.get('saved_via') or 'not saved'})"
    ]
    for item in r["applied"]:
        detail = item.get("prototype") or item.get("datatype") or ""
        out.append(f"  OK  {item.get('addr') or item.get('target')} -> {detail}")
    for item in r["failed"]:
        out.append(f"  ERR {item.get('target')}: {item.get('error') or item.get('message')}")
    return "\n".join(out)


def fmt_map(r: dict[str, Any]) -> str:
    head = f"{r['from']} -> {r['op']}"
    if r.get("grep"):
        head += f" (grep: {r['grep']})"
    head += f", {r['matched']}/{r['scanned']} function(s), {r['hits']} hit(s), {r['elapsed_ms']}ms"
    if not r["matched"]:
        return f"{head}\n  (nothing matched - widen --from or drop --grep)"
    out = [head]
    for item in r["results"]:
        label = f"  {item.get('addr')} {item.get('name')} ({item.get('size')}b)"
        if item.get("error"):
            out.append(f"{label}\n      error: {item['error']}")
            continue
        if item.get("lines") and not item.get("hits"):
            out.append(f"{label} {item['lines']} line(s)")
            continue
        # the row keeps a *count* in "hits" and the matches in "matched"; iterating
        # "hits" crashed the client with "'int' object is not iterable"
        out.append(f"{label} {item['hits']} hit(s)")
        for hit in item.get("matched") or []:
            if "line" in hit:
                out.append(f"      {hit['line']}: {str(hit.get('text', ''))[:110]}")
            else:
                out.append(f"      {str(hit.get('text', ''))[:110]}")
    return "\n".join(out)


def fmt_report(r: dict[str, Any]) -> str:
    return r["markdown"].rstrip("\n")


def fmt_cross_xref(r: dict[str, Any]) -> str:
    if not r["binaries"]:
        return f"(no match for {r['query']!r} in {r['searched']} program(s))"
    out = [f"{r['query']} -> {len(r['binaries'])} program(s) of {r['searched']} searched"]
    for b in r["binaries"]:
        if b.get("error"):
            out.append(f"  {b['binary']}: {b['error']}")
            continue
        out.append(f"  {b['binary']}: {b['count']} hit(s)")
        for m in b["matches"][:6]:
            users = ", ".join(str(x.get("function") or x.get("from")) for x in m["refs"][:3]) or "-"
            out.append(f"    {m['addr']}  {m['value'][:70]}")
            out.append(f"      used by: {users}")
    return "\n".join(out)


def fmt_slice(r: dict[str, Any]) -> str:
    if r.get("direction") == "forward":
        head = (
            f"# {r['from']} @ {r['addr']}  reaches {r['total_imports']} import(s) "
            f"via {r['functions_seen']} function(s)"
        )
        if not r.get("reached"):
            return head + chr(10) + "  (reaches no external call within the depth limit)"
        out = [head]
        for item in r["reached"]:
            out.append(f"  {item['import']}  (depth {item['depth']})")
            out.append("    " + " -> ".join(item["path"]))
        return chr(10).join(out)
    if not r["paths"]:
        return f"(nothing calls {r['to']!r})"
    out = []
    for p in r["paths"]:
        tag = "reaches entry" if p["reaches_entry"] else "no entry path"
        out.append(f"{p['function']} @ {p['addr']}  via {p['via']}  [{tag}]")
        if p["path"]:
            out.append("  " + " <- ".join(f"{s['name']}" for s in reversed(p["path"])))
        if p.get("code"):
            out.append("")
            out.append(p["code"])
    return "\n".join(out)


def fmt_similar(r: dict[str, Any]) -> str:
    head = f"{r['target']} @ {r['addr']}  ({r['strings']} strings, {r['imports']} imports)"
    if not r["matches"]:
        return f"{head}\n(no match above threshold in {r['compared']} program(s))"
    out = [head]
    for m in r["matches"]:
        if m.get("error"):
            out.append(f"  {m['binary']}: {m['error']}")
            continue
        out.append(f"  {m['score']:.2f}  {m['binary']}:{m['name']} @ {m['addr']} ({m['size']}b)")
        extra = []
        if m["shared_strings"]:
            extra.append("str: " + ", ".join(str(s)[:30] for s in m["shared_strings"]))
        if m["shared_imports"]:
            extra.append("imp: " + ", ".join(m["shared_imports"]))
        if extra:
            out.append("        " + " | ".join(extra))
    return "\n".join(out)


def fmt_job(r: dict[str, Any]) -> str:
    if "jobs" not in r:
        # the reply to *starting* a job: {job, cmd, state}, not the queue
        if not r.get("job"):
            return "(no jobs; `ghlab job <cmd> <binary>` starts one)"
        job = r["job"]
        return (
            f"== {job} {r.get('state', 'queued')}  {r.get('cmd', '?')}"
            f"{chr(10)}   (watch: `ghlab job --id {job}`, stop: `ghlab cancel {job}`)"
        )
    jobs = r.get("jobs") or []
    if not jobs:
        return "(no jobs; `ghlab job <cmd> <binary>` starts one)"
    head = f"== {len(jobs)} job(s)"
    if "running" in r:
        head += f", {r['running']} active"
    out = [head]
    for job in jobs:
        out.append(
            f"   {job['job']:<5} {job['state']:<10} {job['elapsed_ms'] / 1000:7.1f}s  {job['cmd']}"
        )
        if job.get("error"):
            out.append(f"         error: {job['error']}")
        if "result" in job:
            fmt = FORMATTERS.get(job["cmd"])
            body: Any = job["result"]
            if fmt is not None and isinstance(body, dict):
                out.extend("   " + line for line in fmt(body).splitlines())
            else:
                out.extend(
                    "   " + line
                    for line in json.dumps(body, ensure_ascii=False, indent=2).splitlines()
                )
    if any(j["state"] in ("queued", "running") for j in jobs):
        out.append("   (cancel with `ghlab cancel <job>`)")
    return chr(10).join(out)


def fmt_cancel(r: dict[str, Any]) -> str:
    ids = ", ".join(r.get("cancel_requested") or []) or "nothing to stop"
    return f"cancel requested: {ids}" + chr(10) + f"   {r.get('note') or ''}".rstrip()


def fmt_overview(r: dict[str, Any]) -> str:
    if not r["binaries"]:
        return "(project is empty; import something first)"
    out = [f"# {len(r['binaries'])} program(s) in {r['project']}  ({r['elapsed_ms']}ms)"]
    out.append(f"  {'binary':<24} {'fn':>5} {'str':>5} {'imp':>4} {'notes':>5} {'claims':>6}  last")
    for b in r["binaries"]:
        if b.get("error"):
            out.append(f"  {b['binary']:<24} ! {b['error']}")
            continue
        claims = str(b["claims"])
        if b["failing_claims"]:
            claims += f" ({b['failing_claims']} FAIL)"
        last = b.get("last")
        tail = f"{last['op']} {last['summary']}"[:40] if last else "-"
        out.append(
            f"  {b['binary']:<24} {b['functions']:>5} {b['strings']:>5} {b['imports']:>4} "
            f"{b['notes']:>5} {claims:>6}  {tail}"
        )
    return chr(10).join(out)


def fmt_audit(r: dict[str, Any]) -> str:
    head = (
        f"# audit: {r['notes_checked']} note(s) with claims  "
        f"{r['claims']['passed']} ok / {r['claims']['failed']} fail / "
        f"{r['claims']['unknown']} unknown  ({r['elapsed_ms']}ms)"
    )
    if not r["findings"]:
        return head + chr(10) + "every stored claim still holds"
    out = [head]
    for f in r["findings"]:
        out.append(f"  [{f['status'].upper()}] {f['binary']} #{f['id']} {f['function'] or '-'}")
        out.append(f"        {f['text']}")
        for row in f["results"]:
            mark = {True: "OK", False: "FAIL"}.get(row.get("ok"), "??")
            out.append(f"        {mark} {row['claim']} - {row['detail']}")
    return chr(10).join(out)


def fmt_journal(r: dict[str, Any]) -> str:
    if not r["entries"]:
        return "(nothing recorded yet; mutating commands append here automatically)"
    out = [f"# {r['shown']} of {r['total']} entry(s)  {r['path']}"]
    for e in r["entries"]:
        flag = "  ERR" if e.get("error") else ""
        detail = e.get("summary") or e.get("error") or ""
        out.append(f"  {e['at']}  {e['op']:<9} {e.get('binary') or '-':<20} {detail}{flag}")
    return chr(10).join(out)


def fmt_family(r: dict[str, Any]) -> str:
    if not r["clusters"]:
        return "(no family found; lower --min-score)"
    out = []
    for c in r["clusters"]:
        out.append(f"# family of {c['size']}  max_score {c['max_score']}  ({r['elapsed_ms']}ms)")
        for prog in c["programs"]:
            hub = ", ".join(f"{h['name']} x{h['callers']}" for h in prog["hubs"]) or "-"
            out.append(
                f"  {prog['binary']}  {prog['functions']} fn  {prog['strings']} str  "
                f"{prog['imports']} imp  notes {prog['notes']}  [{prog['md5'][:8]}]"
            )
            out.append(f"    hubs  {hub}")
            if prog["tags"]:
                out.append(f"    tags  {', '.join(prog['tags'])}")
        if c["shared_imports"]:
            out.append(f"  shared imports  {', '.join(c['shared_imports'])}")
        if c["shared_strings"]:
            out.append(f"  shared strings  {', '.join(c['shared_strings'])}")
    return chr(10).join(out)


def fmt_campaign(r: dict[str, Any]) -> str:
    out = [
        f"{r['binaries']} program(s) -> {len(r['clusters'])} cluster(s) at min_score {r['min_score']}"
    ]
    for i, c in enumerate(r["clusters"], 1):
        out.append(f"  [{i}] {c['size']} member(s), max {c['max_score']:.2f}")
        out.append("      " + ", ".join(c["members"]))
        if c["shared_imports"]:
            out.append("      imports: " + ", ".join(c["shared_imports"][:6]))
        if c["shared_strings"]:
            out.append("      strings: " + ", ".join(c["shared_strings"][:4]))
    for e in r.get("errors") or []:
        out.append(f"  {e['binary']}: {e['error']}")
    return "\n".join(out)


FORMATTERS = {
    "ping": fmt_ping,
    "bytes": fmt_bytes,
    "disasm": fmt_disasm,
    "rename": fmt_rename,
    "comment": fmt_comment,
    "binaries": fmt_binaries,
    "info": fmt_info,
    "analyze": fmt_analyze,
    "functions": fmt_functions,
    "decompile": fmt_decompile,
    "strings": fmt_strings,
    "scan": fmt_scan,
    "offsets": fmt_offsets,
    "struct": fmt_struct,
    "fid": fmt_fid,
    "import": fmt_import,
    "imports": fmt_imports,
    "exports": fmt_exports,
    "symbols": fmt_symbols,
    "vtable": fmt_vtable,
    "vtables": fmt_vtables,
    "names": fmt_names,
    "xrefs": fmt_xrefs,
    "graph": fmt_graph,
    "digest": fmt_digest,
    "find": fmt_find,
    "index": fmt_index,
    "diff": fmt_diff,
    "emulate": fmt_emulate,
    "decrypt": fmt_decrypt,
    "patch": fmt_patch,
    "revert": fmt_revert,
    "set_type": fmt_set_type,
    "bookmark": fmt_bookmark,
    "note": fmt_note,
    "verify": fmt_verify,
    "notes": fmt_notes,
    "report": fmt_report,
    "map": fmt_map,
    "types": fmt_types,
    "pdb": fmt_pdb,
    "cross_xref": fmt_cross_xref,
    "slice": fmt_slice,
    "similar": fmt_similar,
    "campaign": fmt_campaign,
    "family": fmt_family,
    "journal": fmt_journal,
    "overview": fmt_overview,
    "job": fmt_job,
    "cancel": fmt_cancel,
    "audit": fmt_audit,
}


# ------------------------------------------------------------- daemon lifecycle


def _ghidra_env_ok() -> bool:
    found = ghidra_dir()
    if found and Path(found).expanduser().is_dir():
        os.environ["GHIDRA_INSTALL_DIR"] = str(Path(found).expanduser())
        return True
    print(
        "ghlab: GHIDRA_INSTALL_DIR is not set (run `ghlab setup --ghidra <dir>`, or export it)",
        file=sys.stderr,
    )
    return False


def cmd_serve(args) -> int:
    from .server import serve

    if not _ghidra_env_ok():
        return 2
    if not _pyghidra_ok():
        print(
            f"ghlab: {sys.executable} cannot import jpype/pyghidra, so it cannot host Ghidra",
            file=sys.stderr,
        )
        print(
            "       install ghlab in the venv that has them, run this module with that "
            "interpreter, or set GHLAB_PYTHON=<venv python> (`ghlab doctor` prints it)",
            file=sys.stderr,
        )
        return 2
    serve(args.host, args.port, args.project_dir, args.project_name)
    return 0


def _rotate_log(path: Path, limit: int = 8 << 20) -> None:
    """Keep one previous log file.

    Rotation happens before the detached daemon opens the log: on Windows an
    open handle cannot be renamed, so the running process must never own it.
    """
    try:
        if not path.exists() or path.stat().st_size <= limit:
            return
        backup = path.with_name(path.name + ".1")
        backup.unlink(missing_ok=True)
        path.replace(backup)
    except OSError:
        pass


def _pidfile(path: Path) -> dict[str, Any]:
    """Read the daemon pidfile; tolerate the old plain-pid format."""
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return {}
    if raw.startswith("{"):
        try:
            return dict(json.loads(raw))
        except json.JSONDecodeError:
            return {}
    return {"pid": int(raw)} if raw.isdigit() else {}


def _check(name: str, ok: bool, detail: str, fix: str = "", warn: bool = False) -> dict[str, Any]:
    return {
        "check": name,
        "status": "ok" if ok else ("warn" if warn else "fail"),
        "detail": detail,
        "fix": "" if ok else fix,
    }


def cmd_doctor(args) -> int:
    """Answer "why does this not work on this machine" before the agent has to ask.

    Every check is local and cheap; none of them starts a JVM. Output is meant to be
    pasted into a bug report, so `--json` carries the same facts.
    """
    checks: list[dict[str, Any]] = []

    env_dir = ghidra_dir()
    source = "env" if os.environ.get("GHIDRA_INSTALL_DIR") else ("setup file" if env_dir else "")
    install = Path(env_dir).expanduser() if env_dir else None
    checks.append(
        _check(
            "GHIDRA_INSTALL_DIR",
            bool(install and install.is_dir()),
            str(install) + f" ({source})" if install else "not set",
            r"run `ghlab setup --ghidra <dir>` (or export GHIDRA_INSTALL_DIR), e.g. 'C:\ghidra_12.2_PUBLIC'",
        )
    )
    headless = install / "support" / "analyzeHeadless" if install else None
    checks.append(
        _check(
            "ghidra launcher",
            bool(headless and headless.exists()),
            str(headless) if headless else "(skipped)",
            "this does not look like a Ghidra install; check the folder contains support/analyzeHeadless",
        )
    )

    java = shutil.which("java") or (
        str(Path(os.environ["JAVA_HOME"]) / "bin" / "java") if os.environ.get("JAVA_HOME") else ""
    )
    checks.append(
        _check(
            "java",
            bool(java and Path(java).exists()),
            java or "not found",
            "install a JDK (Ghidra 12 needs 21+) or set JAVA_HOME",
        )
    )

    have_jpype = have_pyghidra = False
    try:
        import jpype  # noqa: F401

        have_jpype = True
    except Exception:  # noqa: BLE001
        pass
    try:
        import pyghidra  # noqa: F401

        have_pyghidra = True
    except Exception:  # noqa: BLE001
        pass
    said = f"jpype={have_jpype} pyghidra={have_pyghidra} ({sys.executable})"
    if os.environ.get("GHLAB_PYTHON"):
        said += f"; GHLAB_PYTHON={os.environ['GHLAB_PYTHON']}"
    checks.append(
        _check(
            "pyghidra + jpype",
            have_jpype and have_pyghidra,
            said,
            "install them offline from the Ghidra bundle: "
            "uv pip install --python <venv> --no-index --find-links <Ghidra>/Ghidra/Features/PyGhidra/pypkg/dist jpype1 pyghidra",
        )
    )

    wheels: list[str] = []
    if install:
        dist = install / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
        wheels = [p.name for p in sorted(dist.glob("*.whl"))] if dist.is_dir() else []
    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    platform_wheel = any(tag in w or w.endswith("-any.whl") for w in wheels)
    checks.append(
        _check(
            "offline wheels",
            bool(wheels) and platform_wheel,
            f"{len(wheels)} wheel(s)"
            + (f", none for {tag}" if wheels and not platform_wheel else ""),
            f"the bundle has no wheel for {tag}; either use a matching interpreter or install from PyPI",
            warn=True,
        )
    )

    url = (
        getattr(args, "url", None)
        or os.environ.get("GHLAB_URL")
        or f"http://{args.host}:{args.port}/"
    )
    client = Client(url)
    running = False
    detail = f"not reachable at {url}"
    try:
        ping = client.call("ping")
        running = True
        count = ping.get("binaries")
        if isinstance(count, list):  # older daemons answered with the list itself
            count = len(count)
        detail = (
            f"{url} project={ping.get('project')} binaries={count} busy={ping.get('busy') or '-'}"
        )
    except Exception as ex:  # noqa: BLE001
        detail = f"{type(ex).__name__}: {ex}"
    checks.append(
        _check(
            "daemon",
            running,
            detail,
            f"start one: ghlab start --port {args.port} --project-dir <dir> --project-name <name>",
        )
    )

    if running:
        pid_path = Path(args.project_dir).expanduser() / ".ghlab.pid"
        local = _pidfile(pid_path)
        want = session.code_stamp()
        # the daemon knows which code *it* loaded; the pidfile here is the local one and
        # is simply absent when the daemon belongs to another project directory
        have = ping.get("stamp") or local.get("stamp")
        checks.append(
            _check(
                "daemon code",
                have == want,
                f"running={have or 'unknown'} installed={want}",
                "the daemon is on older code; ghlab start restarts it",
                warn=True,
            )
        )

    host = _host_python()
    checks.append(
        _check(
            "host interpreter",
            bool(host),
            host or f"none of GHLAB_PYTHON, {sys.executable}, setup's python can import pyghidra",
            "set GHLAB_PYTHON=<venv python>, or run `ghlab setup` from the interpreter that has "
            "jpype/pyghidra -- `start` spawns the daemon with it",
            warn=True,
        )
    )

    procs = _ghlab_processes()
    loose = _strays(procs, _recorded_pids(procs))
    detail = f"{len(procs)} ghlab process(es)"
    if loose:
        detail += ", not in any pidfile: " + ", ".join(
            f"{p['pid']} {p['role']}" + (f":{p['port']}" if p["port"] else "") for p in loose[:6]
        )
    checks.append(
        _check(
            "stray processes",
            not loose,
            detail,
            "a leftover daemon keeps its port and project lock; `ghlab stop --all`",
            warn=True,
        )
    )

    project = Path(args.project_dir).expanduser()
    writable = False
    try:
        project.mkdir(parents=True, exist_ok=True)
        probe = project / ".ghlab-write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        writable = True
    except OSError as ex:
        detail = f"{project}: {ex}"
    checks.append(
        _check(
            "project dir",
            writable,
            detail if not writable else str(project),
            "pick a writable folder with --project-dir",
        )
    )

    checks.append(
        _check(
            "versions",
            True,
            f"ghlab {__version__} | python {platform.python_version()} | {platform.platform()}",
        )
    )

    failures = [c for c in checks if c["status"] == "fail"]
    if args.json:
        print(json.dumps({"ok": not failures, "checks": checks}, indent=2, ensure_ascii=False))
        return 1 if failures else 0
    mark = {"ok": "ok  ", "warn": "warn", "fail": "FAIL"}
    for c in checks:
        print(f"  {mark[c['status']]}  {c['check']:<20} {c['detail']}")
        if c["fix"]:
            print(f"        -> {c['fix']}")
    if failures:
        print(f"{chr(10)}{len(failures)} check(s) failed")
        return 1
    print(f"{chr(10)}all checks passed")
    return 0


# `selftest` exists because this project has no CI to run the suite for you: it runs the
# same tests a maintainer would, in a child interpreter, and prints one line per tier.
# A failure is reported by its tail, not its whole log -- the log is 700 lines of dots
# and the four lines that matter are at the bottom.
_SELFTEST_TIERS: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("offline", "test_*.py", {}),
    ("live", "test_live*.py", {"GHLAB_LIVE": "1"}),
)

_COUNT_RE = re.compile(r"^(?:FAILED|OK)\b(?:\s*\((.*)\))?", re.M)
_RAN_RE = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s", re.M)


def _selftest_run(root: Path, pattern: str, extra: dict[str, str], timeout: float) -> dict:
    """One tier, in a child interpreter, summarised.

    A child (not `unittest.main` in-process) because the suite imports pyghidra lazily
    and a JVM started by one tier would leak into the next; also because a test that
    calls `sys.exit` should not take the reporter down with it.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        p for p in (str(root / "src"), env.get("PYTHONPATH", "")) if p
    )
    env["PYTHONIOENCODING"] = "utf-8"
    env.update(extra)
    cmd = [
        sys.executable,
        "-m",
        "unittest",
        "discover",
        "-s",
        "tests",
        "-p",
        pattern,
    ]
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        text, code = (proc.stdout or "") + (proc.stderr or ""), proc.returncode
    except subprocess.TimeoutExpired as ex:
        timed_out = True
        part = ex.stdout or ""
        if isinstance(part, bytes):
            part = part.decode("utf-8", "replace")
        text, code = part, -1
    ran = _RAN_RE.search(text)
    tail = _COUNT_RE.search(text)
    counts: dict[str, int] = {}
    if tail and tail.group(1):
        for item in tail.group(1).split(","):
            key, _, value = item.partition("=")
            if value.strip().isdigit():
                counts[key.strip()] = int(value)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return {
        "tier": pattern,
        "ok": code == 0,
        "timed_out": timed_out,
        "tests": int(ran.group(1)) if ran else 0,
        "failures": counts.get("failures", 0),
        "errors": counts.get("errors", 0),
        "skipped": counts.get("skipped", 0),
        "ms": int(1000 * (time.monotonic() - started)),
        "tail": lines[-40:],
    }


def cmd_selftest(args) -> int:
    """Run the test suite on *this* machine -- the job a CI badge would do.

    `--live` adds the tier that stands up a throwaway daemon and drives it with the
    smallest sample binary the OS ships, so "it works on my machine" is one command.
    """
    root = _repo_root()
    if root is None or not (root / "tests").is_dir():
        print(
            "ghlab: no test tree next to this install (a wheel does not ship tests); "
            "run selftest from a checkout",
            file=sys.stderr,
        )
        return 2
    wanted = [t for t in _SELFTEST_TIERS if t[0] == "offline" or args.live]
    results = []
    for name, pattern, extra in wanted:
        if name == "live":
            print(f"ghlab: running the {name} tier (a throwaway daemon; ~30s) ...", file=sys.stderr)
        result = _selftest_run(root, pattern, extra, args.timeout)
        result["tier"] = name
        results.append(result)
    ok = all(r["ok"] for r in results)
    if args.json:
        _print_json({"ok": ok, "python": platform.python_version(), "tiers": results})
        return 0 if ok else 1
    print(f"ghlab selftest  (ghlab {__version__}, python {platform.python_version()})")
    for r in results:
        spent = f"{r['ms'] / 1000:.1f}s"
        if r["timed_out"]:
            said = f"timed out after {spent}"
        elif r["tests"] == 0:
            said = "no tests collected"
        else:
            said = (
                f"{r['tests']} tests, {r['failures']} failed, "
                f"{r['errors']} errors, {r['skipped']} skipped"
            )
        print(f"  {'ok  ' if r['ok'] else 'FAIL'}  {r['tier']:<8} {said:<48} {spent}")
        if not r["ok"]:
            for line in r["tail"]:
                print(f"        {line}")
        elif r["tests"] and r["skipped"] == r["tests"]:
            print("        -> every test skipped; run `ghlab doctor` for the missing piece")
    if ok:
        print("\nall tiers passed")
        return 0
    print("\nset GHLAB_DEBUG=1 for the daemon's own log; paste the lines above into a bug report")
    return 1


# Every client speaks the same stdio protocol; only the file and the key names differ.
# ``mcpconfig`` owns the shapes and the writing; these are the human-facing labels.
_MCP_CLIENTS: dict[str, str] = {
    "pi": "~/.pi/agent/mcp.json (or .pi/mcp.json in a project); takes a `timeout` in seconds",
    "claude": "~/.claude.json and .mcp.json in a project (Claude Code)",
    "claude-desktop": "claude_desktop_config.json (Claude Desktop)",
    "gemini": "~/.gemini/settings.json (Gemini CLI)",
    "cursor": "~/.cursor/mcp.json and .cursor/mcp.json (Cursor)",
    "windsurf": "mcp_config.json (Windsurf / Devin Desktop)",
    "codex": "~/.codex/config.toml",
    "vscode": ".vscode/mcp.json and .github/mcp.json (VS Code + Copilot)",
    "zed": "Zed settings.json; reads `context_servers`, not `mcpServers`",
    "opencode": "~/.config/opencode/opencode.json; `command` is one array",
    "goose": "~/.config/goose/config.yaml; YAML, `cmd`/`envs`",
    "commandcode": "~/.commandcode/mcp.json (`cmd mcp add -s user`); `transport: stdio`",
}

# Names that are the same file shape as another client (installed() reports the files).
_ALIAS = {"claude-desktop": "claude"}


def _repo_root() -> Path | None:
    """The checkout this ghlab runs from, if it is one (an installed wheel has none)."""
    for parent in Path(__file__).resolve().parents:
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "ghlab").is_dir():
            return parent
    return None


def _mcp_payload(cfg: dict[str, Any]) -> dict[str, Any]:
    """The command, args and env an agent needs to start `ghlab mcp` on this machine.

    ``uv`` comes first when it is installed: the MCP server itself has no third-party
    dependencies, so `uv run --no-project python` is a portable launcher that needs no
    venv path, no shell activation and no per-OS layout.  The daemon still needs the
    interpreter that can import Ghidra, so that one is passed along in GHLAB_PYTHON.
    """
    port = default_port()
    known = projects(cfg)
    env: dict[str, str] = {"GHLAB_TIMEOUT": str(DEFAULT_TIMEOUT), "GHLAB_AUTOSTART": "1"}
    root = _repo_root()
    if root is not None:
        # the server imports ghlab from the checkout; the client may start it anywhere.
        # os.pathsep, not ":" or ";" -- that separator is the one thing about these
        # values that differs per OS, and it stays right if a second path is ever added.
        env["PYTHONPATH"] = os.pathsep.join([str(root / "src")])
    if cfg.get("ghidra"):
        env["GHIDRA_INSTALL_DIR"] = str(cfg["ghidra"])
    interpreter = cfg.get("python") or _host_python()
    if interpreter:
        env["GHLAB_PYTHON"] = interpreter
    if len(known) > 1:
        # More than one project: the router needs the registry, and a pinned
        # GHLAB_URL would collapse it back to a single daemon.
        env["GHLAB_CONFIG"] = str(config_path())
    else:
        env["GHLAB_URL"] = f"http://{cfg.get('host') or DEFAULT_HOST}:{port}"
        env["GHLAB_PROJECT_DIR"] = str(cfg.get("project_dir") or default_project_dir())
        env["GHLAB_PROJECT_NAME"] = str(cfg.get("project_name") or "ghlab")
        env["GHLAB_PORT"] = str(port)
    uv = shutil.which("uv")
    if uv:
        return {
            # absolute: a client started from a dock icon has a much smaller PATH than
            # this shell, and "uv" would then simply not be found
            "command": uv,
            "args": [
                "run",
                "--quiet",
                "--no-project",
                "--python",
                ">=3.10",
                "python",
                "-m",
                "ghlab.mcp",
            ],
            "env": env,
        }
    return {
        # no uv: the interpreter the client runs has to be the one that can import us
        "command": interpreter or sys.executable,
        "args": ["-m", "ghlab.mcp"],
        "env": env,
    }


def _mcp_entry(client: str, payload: dict[str, Any]) -> str:
    """One client's config, in the dialect its file is written in."""
    return mcpconfig.render(_ALIAS.get(client, client), payload)


def _mcp_snippet(cfg: dict[str, Any], client: str = "all") -> str:
    """Config text for one agent client, or for every client we know the shape of."""
    payload = _mcp_payload(cfg)
    known = projects(cfg)
    header = f"config: {config_path()} ({len(known)} project(s): {', '.join(known)})"
    names = list(_MCP_CLIENTS) if client == "all" else [client]
    blocks = [header, ""]
    for name in names:
        blocks.append(f"== {name}  ({_MCP_CLIENTS[name]})")
        blocks.append(_mcp_entry(name, payload))
        blocks.append("")
    if client == "all":
        blocks.append(
            "every client above starts the same command; only the file and the key names "
            "differ.  If a client cuts a call off, raise its per-call timeout: a cold daemon "
            "spends 30-45s starting Ghidra (GHLAB_TIMEOUT is what a call waits, "
            f"{DEFAULT_TIMEOUT}s); work that takes minutes belongs in `ghlab job`."
        )
    return "\n".join(blocks).rstrip()


def _payload_warnings(cfg: dict[str, Any]) -> list[str]:
    """Paths in the setup file that no longer exist, so we do not write dead env values."""
    out = []
    for key, hint in (
        ("ghidra", "ghlab setup --ghidra <dir>"),
        ("python", "GHLAB_PYTHON=<that interpreter> ghlab setup"),
    ):
        value = cfg.get(key)
        if value and not Path(str(value)).exists():
            out.append(f"ghlab: the setup file's {key} ({value}) is gone; run `{hint}`")
    return out


def _install_mcp(args, cfg: dict[str, Any]) -> int:
    """Write our entry into each installed client's config file (in place, merged)."""
    wanted = list(_MCP_CLIENTS) if args.install_mcp == "all" else [args.install_mcp]
    files = {_ALIAS.get(name, name) for name in wanted}
    if args.install_mcp == "all":
        have = set(mcpconfig.installed())
        files = {name for name in files if name in have}
        if not files:
            print("no agent config found on this machine; `ghlab setup --print-mcp` prints")
            print("the block to paste into whichever client you install next")
            return 0
    for line in _payload_warnings(cfg):
        print(line)
    report = mcpconfig.install(sorted(files), _mcp_payload(cfg), dry_run=args.dry_run)
    for line in report:
        print(line)
    wrote = sum(1 for line in report if "wrote" in line or "would" in line)
    print(
        f"\n{wrote} of {len(report)} file(s) {('to write' if args.dry_run else 'changed')}; "
        "restart the client to pick it up"
    )
    return 0


def _skill_dest() -> Path:
    """Where the agent client looks for skills on this machine."""
    return Path.home() / ".agents" / "skills" / "ghlab" / "SKILL.md"


def _install_skill(args) -> int:
    """Copy the packaged SKILL.md into the agent clients' skill directory.

    Pure local, zero network: the whole point of ghlab is that an agent picks it up
    without a fetch step.  --dry-run prints what would be written.
    """
    from importlib import resources

    source = resources.files("ghlab") / "data" / "SKILL.md"
    if not source.is_file():
        print("ghlab: packaged SKILL.md is missing; reinstall the package", file=sys.stderr)
        return 2
    text = source.read_text(encoding="utf-8")
    dest = _skill_dest()
    if args.dry_run:
        print(f"would write {dest} ({len(text)} bytes, from packaged SKILL.md)")
        return 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    existed = dest.is_file() and dest.read_text(encoding="utf-8") == text
    dest.write_text(text, encoding="utf-8", newline="\n")
    if existed:
        print(f"skill already current: {dest}")
    else:
        print(f"wrote {dest} ({len(text)} bytes)")
    print("restart the agent client (or reload skills) to pick it up")
    return 0


def _wheelhouse(install: Path | None) -> Path | None:
    """The PyGhidra wheel directory that ships inside a Ghidra install tree."""
    if not install:
        return None
    dist = install / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
    return dist if dist.is_dir() else None


def _install_wheels(args) -> int:
    """Install jpype/pyghidra from the Ghidra bundle's own wheels, never touching PyPI.

    This is the offline path: a fresh venv + a Ghidra install is all a new machine needs.
    """
    cfg = load_config()
    install = Path(args.ghidra).expanduser() if args.ghidra else None
    if install is None:
        ghidra = cfg.get("ghidra") or os.environ.get("GHIDRA_INSTALL_DIR")
        install = Path(ghidra).expanduser() if ghidra else None
    dist = _wheelhouse(install)
    if dist is None:
        print(
            "ghlab: no bundled PyGhidra wheel directory found; pass --ghidra <install> "
            "(expects Ghidra/Features/PyGhidra/pypkg/dist)",
            file=sys.stderr,
        )
        return 2
    wheels = sorted(p.name for p in dist.glob("*.whl"))
    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    if not any(tag in w or w.endswith("-any.whl") for w in wheels):
        print(
            f"ghlab: the bundle has no wheel for {tag}; use a matching interpreter or PyPI",
            file=sys.stderr,
        )
        return 2
    python = cfg.get("python") or os.environ.get("GHLAB_PYTHON") or sys.executable
    packages = ["jpype1", "pyghidra", "setuptools", "wheel"]
    uv = shutil.which("uv")
    if uv:
        cmd = [uv, "pip", "install", "--python", python, "--no-index", "--find-links", str(dist)]
    else:
        cmd = [python, "-m", "pip", "install", "--no-index", "--find-links", str(dist)]
    cmd += packages
    printable = " ".join(str(c) for c in cmd)
    if args.dry_run:
        print(f"would run: {printable}")
        print(f"  python: {python}\n  wheels: {len(wheels)} in {dist}")
        return 0
    print(f"installing from {dist} ({len(wheels)} wheel(s), no network)")
    print(f"  {' '.join(str(c) for c in cmd)}")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
    except (OSError, subprocess.SubprocessError) as ex:
        print(f"ghlab: could not run the installer: {ex}", file=sys.stderr)
        return 2
    if proc.returncode != 0:
        tail = ((proc.stdout or "") + (proc.stderr or "")).strip().splitlines()[-12:]
        print("ghlab: wheel install failed:", file=sys.stderr)
        for line in tail:
            print("  " + line, file=sys.stderr)
        return 1
    print(f"ok: jpype1 + pyghidra installed into {python}; run `ghlab doctor` to confirm")
    return 0


def cmd_setup(args) -> int:
    """Write ~/.ghlab/config.json so no environment variables are needed.

    `--print-mcp` is the useful half for wiring a *different* agent: it prints the
    config with the real interpreter path, daemon URL and autostart env baked in.
    """
    if args.install_mcp:
        return _install_mcp(args, load_config())
    if args.install_skill:
        return _install_skill(args)
    if args.wheels:
        return _install_wheels(args)
    cfg = load_config()
    changed = False
    if args.ghidra:
        candidate = Path(args.ghidra).expanduser()
        if not (candidate / "support" / "analyzeHeadless").exists():
            print(
                f"ghlab: {candidate} does not look like a Ghidra install "
                "(no support/analyzeHeadless)",
                file=sys.stderr,
            )
            return 2
        cfg["ghidra"] = str(candidate)
        changed = True
    if not args.add_project:
        # --project-dir/--port describe the default project; when adding a project
        # they describe the one being added, so they must not touch the legacy keys.
        for key, value in (
            ("project_dir", args.cfg_project_dir),
            ("project_name", args.cfg_project_name),
            ("port", args.cfg_port),
        ):
            if value:
                cfg[key] = value
                changed = True
    if args.discover is not None:
        roots = [Path(p).expanduser() for p in (args.discover or [Path.home() / "re"])]
        known = projects(cfg)
        found = discover_projects(roots, known=known, base_port=args.add_port)
        if not found:
            print(f"no unregistered Ghidra project under {', '.join(str(r) for r in roots)}")
        for target in found:
            print(f"found {target.name:<12} {target.project_dir}  -> {target.url}")
            if not args.dry_run:
                register_project(
                    target.name,
                    url=target.url,
                    project_dir=target.project_dir,
                    project_name=target.project_name,
                )
        if found and not args.dry_run:
            cfg = load_config()
            changed = True
            print(
                f"registered {len(found)} project(s); run `ghlab start --port <port>` per project"
            )
    if args.add_project:
        port = args.cfg_port or (args.add_port or 0)
        if not port:
            print("ghlab: --add-project needs --port", file=sys.stderr)
            return 2
        url = f"http://{getattr(args, 'host', None) or DEFAULT_HOST}:{port}"
        project_dir = args.cfg_project_dir or default_project_dir()
        project_name = args.cfg_project_name or args.add_project
        register_project(
            args.add_project,
            url=url,
            project_dir=project_dir,
            project_name=project_name,
            make_default=bool(args.default_project),
        )
        cfg = load_config()
        changed = True
        print(f"registered project {args.add_project} -> {url} ({project_name})")
    if args.remove_project:
        if not remove_project(args.remove_project):
            print(f"ghlab: no such project {args.remove_project!r}", file=sys.stderr)
            return 2
        cfg = load_config()
        changed = True
        print(f"removed project {args.remove_project}")
    if args.default_project:
        cfg["default"] = args.default_project
        save_config(cfg)
        changed = True
        print(f"default project = {args.default_project}")
    # Remember the interpreter that can actually host Ghidra: `start` may be run later
    # by a different one (uv run, the system python), and it has to know where to spawn.
    # `_host_python` prefers GHLAB_PYTHON, so a setup run from the wrong interpreter
    # still records the right one.
    host = _host_python()
    if host and cfg.get("python") != host:
        cfg["python"] = host
        changed = True
    if changed:
        path = save_config(cfg)
        print(f"wrote {path}")
    if not cfg:
        print("nothing configured yet; try `ghlab setup --ghidra <dir> --project-dir <dir>")
        return 1
    if args.print_mcp:
        for line in _payload_warnings(cfg):
            print(line)
        print(_mcp_snippet(cfg, args.print_mcp))
    elif not changed:
        print(_mcp_snippet(cfg))
    else:
        print(f"ghidra      {cfg.get('ghidra') or '(unset)'}")
        print(f"project     {cfg.get('project_dir')} ({cfg.get('project_name')})")
        print(f"daemon      http://{cfg.get('host') or DEFAULT_HOST}:{default_port()}/")
        print("next        ghlab start && ghlab doctor")
        print("")
        print(_mcp_snippet(cfg))
    return 0


def _default_target(cfg: dict[str, Any] | None = None) -> config.Target:
    """The project a bare `ghlab start` / `serve` / `status` means: the configured default.

    The legacy top-level ``project_dir`` / ``port`` keys describe whichever project was
    set up first, so a registry with several projects would otherwise start (and probe)
    that one while every other command routed to the default.  `projects()` reads the
    registry, falls back to the legacy keys, and always returns something.
    """
    cfg = config.load_config() if cfg is None else cfg
    targets = config.projects(cfg)
    return targets.get(config.default_project(cfg)) or next(iter(targets.values()))


def _autostart_enabled() -> bool:
    return os.environ.get("GHLAB_AUTOSTART", "").strip().lower() in {"1", "true", "yes", "on"}


def _start_target(target: Any) -> bool:
    """Start a daemon for one configured project (used by --project / autostart)."""
    port = int(str(target.url).rsplit(":", 1)[-1].strip("/") or DEFAULT_PORT)
    args = argparse.Namespace(
        host=str(target.url).split("//")[-1].rsplit(":", 1)[0] or DEFAULT_HOST,
        port=port,
        project_dir=target.project_dir or default_project_dir(),
        project_name=target.project_name or target.name,
        wait=400,
    )
    return cmd_start(args) == 0


def fmt_projects(r: dict[str, Any]) -> str:
    rows = r.get("projects") or []
    if not rows:
        return "no projects configured; run `ghlab setup --ghidra DIR --add-project NAME --port N`"
    out = [f"# {len(rows)} project(s), default = {r.get('default')}"]
    out.append(f"  {'project':<10} {'state':<6} {'binaries':>4}  url / dir")
    for row in rows:
        mark = "*" if row.get("default") else " "
        state = "up" if row.get("alive") else "down"
        count = str(len(row.get("binaries") or []))
        detail = row.get("url") or ""
        if row.get("project_dir"):
            detail += f"  ({row['project_dir']})"
            configured = row.get("configured_project_dir")
            if configured:
                detail += f"  [config: {configured}]"
        out.append(f" {mark}{row['project']:<10} {state:<6} {count:>4}  {detail}")
        for name in (row.get("binaries") or [])[:6]:
            out.append(f"      {name}")
        if len(row.get("binaries") or []) > 6:
            out.append(f"      ... +{len(row['binaries']) - 6} more")
    return chr(10).join(out)


def cmd_projects(args) -> int:
    router = from_config(start=_start_target, autostart=_autostart_enabled())
    try:
        payload = router.describe(refresh=args.refresh)
    except RouteError as ex:
        print(f"ghlab: {ex}", file=sys.stderr)
        return 2
    if args.json:
        _print_json(payload)
    else:
        print(fmt_projects(payload))
    return 0


def _pyghidra_ok(python: str | None = None) -> bool:
    """Can that interpreter import the JVM bridge?

    `start` spawns `sys.executable`, so a CLI running from another interpreter (a
    `uv run`, a system python) would spawn a daemon that dies on `import pyghidra`
    and only say "exited with 1".  Ask first, cheaply.
    """
    exe = python or sys.executable
    try:
        done = subprocess.run(
            [exe, "-c", "import jpype, pyghidra"], capture_output=True, timeout=90
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _host_python() -> str | None:
    """The interpreter that can host Ghidra, or None.

    `start` spawns a daemon with an interpreter of its own choosing, and the CLI is
    often run by one that cannot import pyghidra (`uv run`, the system python).  The
    daemon then dies on its first import and the only clue is "exited with 1".
    GHLAB_PYTHON wins, then this interpreter, then whatever `setup` recorded.
    """
    tried: list[str] = []
    for candidate in (
        os.environ.get("GHLAB_PYTHON"),
        sys.executable,
        load_config().get("python"),
    ):
        if not candidate or candidate in tried:
            continue
        tried.append(str(candidate))
        if _pyghidra_ok(str(candidate)):
            return str(candidate)
    return None


def _no_host_python() -> int:
    print(
        "ghlab: no interpreter I know of can import jpype/pyghidra, so a daemon "
        "spawned from here would die at startup",
        file=sys.stderr,
    )
    print(
        "       point GHLAB_PYTHON at the venv python that has them "
        "(`ghlab doctor` prints the one it is using)",
        file=sys.stderr,
    )
    return 2


def _log_tail(path: Path, lines: int = 8) -> str:
    """The last non-empty lines of the daemon log, indented for a terminal."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    tail = [line for line in text.splitlines() if line.strip()][-lines:]
    return "\n".join("  " + line for line in tail)


def cmd_start(args) -> int:
    client = Client(f"http://{args.host}:{args.port}/")
    pid_path = Path(args.project_dir).expanduser() / ".ghlab.pid"
    running = client.alive()
    if running:
        info = _pidfile(pid_path)
        want = session.code_stamp()
        have = info.get("stamp")
        if have == want:
            print(f"already up on {args.host}:{args.port} (pid {info.get('pid')}, code {want})")
            return 0
    # Choose the interpreter *before* stopping anything: refusing to spawn a corpse is
    # cheap, and it must not leave the reader with no daemon at all.
    python = _host_python()
    if python is None:
        return _no_host_python()
    if running:
        # a daemon on old code silently answers with old behaviour; restart it
        print(
            f"ghlab: running daemon has code {have or 'unknown'}, installed is {want}; restarting"
        )
        if info.get("pid"):
            pid = int(info["pid"])
            if _terminate(pid) != "killed":
                _force_kill(pid)
            pid_path.unlink(missing_ok=True)
            for _ in range(60):
                if not Client(f"http://{args.host}:{args.port}/").alive():
                    break
                time.sleep(0.5)
            if Client(f"http://{args.host}:{args.port}/").alive():
                # starting anyway would fail later on the project lock, which reads as a
                # corrupted project rather than as a daemon that would not die
                owner = _port_owner(args.host, args.port)
                if owner:
                    _force_kill(int(owner))
                time.sleep(1.0)
            if Client(f"http://{args.host}:{args.port}/").alive():
                print(
                    f"ghlab: {args.host}:{args.port} is still held; stop that daemon first",
                    file=sys.stderr,
                )
                return 1
    if not _ghidra_env_ok():
        return 2
    LOGDIR.mkdir(parents=True, exist_ok=True)
    _rotate_log(LOGDIR / "ghlab.log")
    log = open(LOGDIR / "ghlab.log", "ab")  # noqa: SIM115 - handed to the detached child
    cmd = [
        python,
        "-m",
        "ghlab",
        "serve",
        "--host",
        args.host,
        "--port",
        str(args.port),
        "--project-dir",
        args.project_dir,
        "--project-name",
        args.project_name,
    ]
    kwargs: dict[str, Any] = {
        "stdout": log,
        "stderr": log,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            subprocess.DETACHED_PROCESS
            | subprocess.CREATE_NEW_PROCESS_GROUP
            | subprocess.CREATE_NO_WINDOW
        )
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    print(f"ghlab: spawning pid {proc.pid}, log {LOGDIR / 'ghlab.log'}")
    deadline = time.time() + args.wait
    while time.time() < deadline:
        if client.alive():
            real = _pidfile(Path(args.project_dir).expanduser() / ".ghlab.pid").get("pid")
            print(f"ready on http://{args.host}:{args.port}/ (pid {real or proc.pid})")
            return 0
        if proc.poll() is not None:
            print(f"ghlab: daemon exited with {proc.returncode}", file=sys.stderr)
            tail = _log_tail(LOGDIR / "ghlab.log")
            if tail:
                print(f"  last lines of {LOGDIR / 'ghlab.log'}:", file=sys.stderr)
                print(tail, file=sys.stderr)
            return 3
        print(".", end="", flush=True)
        time.sleep(2)
    print(f"\nghlab: not ready after {args.wait}s", file=sys.stderr)
    return 4


def _port_owner(host: str, port: int) -> int | None:
    """PID listening on host:port, without a psutil dependency."""
    if os.name != "nt":
        return _port_owner_posix(port)
    try:
        out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return _parse_netstat(out, host, port)


def _parse_netstat(out: str, host: str, port: int) -> int | None:
    """The listening pid for port, from `netstat -ano` text.

    Matching on the literal "host:port" string missed the daemons netstat reports as
    "0.0.0.0:8771" or "[::]:8771", so `ghlab stop --port` called a live daemon "nothing
    listening" (seen on a real run).  Compare the port and accept a wildcard address.
    """
    wildcard = ("0.0.0.0", "::", "*", "")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[-2].upper() != "LISTENING":
            continue
        local = parts[1]
        if local.rsplit(":", 1)[-1] != str(port):
            continue
        owner = local.rsplit(":", 1)[0].strip("[]")
        if owner in wildcard or owner == host:
            tail = parts[-1]
            # netstat names pid 0 (or System) for sockets it cannot attribute — a venv
            # launcher that re-execs the interpreter does exactly that — and returning 0
            # made `stop` print "nothing listening" over a live daemon
            if tail.isdigit() and int(tail) > 4:
                return int(tail)
    return None


def _daemon_info(host: str, port: int) -> dict[str, Any]:
    """The running daemon's own page (GET /): pid, uptime, readonly.  {} when down."""
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as resp:
            return dict(json.loads(resp.read()))
    except (OSError, ValueError):
        return {}


def _port_owner_posix(port: int) -> int | None:
    """lsof (macOS/BSD) or ss (Linux); both optional, so failure is not fatal."""
    for cmd in (
        ["lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN"],
        ["ss", "-ltnp", f"sport = :{port}"],
    ):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            line = line.strip()
            if line.isdigit():
                return int(line)
            if "pid=" in line:
                tail = line.split("pid=")[1].split(",")[0]
                if tail.isdigit():
                    return int(tail)
    return None


def _force_kill(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
        else:
            os.kill(pid, 9)


def _pidfile_by_port(port: int) -> Path | None:
    """The pidfile whose recorded port matches, or None.

    `stop --port P` used to read the *default* project's pidfile, so stopping a
    throwaway daemon on another port signalled whatever was running there.
    """
    seen: list[Path] = []
    for target in projects(load_config()).values():
        path = Path(target.project_dir).expanduser() / ".ghlab.pid"
        if path in seen:
            continue
        seen.append(path)
        if not path.exists():
            continue
        if int(_pidfile(path).get("port") or 0) == port:
            return path
    return None


def _terminate_one(pid: int) -> str:
    """Ask one process to exit; returns "killed", "gone" or "denied".

    Windows has no SIGTERM: `os.kill` there is `TerminateProcess`, and on a pid that
    has already exited it raises a bare `OSError(winerror=87, "invalid parameter")`
    instead of `ProcessLookupError`.  `ghlab stop` died on exactly that, leaving the
    daemon running.  So on Windows ask `taskkill` (which has a real "no such process"
    answer), and keep the signal path for POSIX.
    """
    if os.name == "nt":
        done = subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, text=True
        )
        return "killed" if done.returncode == 0 else "gone"
    try:
        os.kill(pid, 15)
    except ProcessLookupError:
        return "gone"
    except PermissionError:
        return "denied"
    return "killed"


def _process_table() -> list[dict[str, Any]]:
    """Every python process: pid, parent pid, command line.  Best effort, no deps.

    Windows has no `ps`; the CIM database has the full command line.  This is the only
    way to tell a daemon from a stray interpreter, and it is slow (~0.5s), so callers
    only pay for it when something is wrong.
    """
    rows: list[dict[str, Any]] = []
    if os.name == "nt":
        script = (
            "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | "
            'ForEach-Object { "$($_.ProcessId)`t$($_.ParentProcessId)`t$($_.CommandLine)" }'
        )
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return []
        for line in out.splitlines():
            parts = line.strip().split("	")
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            rows.append({"pid": int(parts[0]), "parent": int(parts[1]), "cmd": parts[2]})
        return rows
    try:
        out = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,args="], capture_output=True, text=True, timeout=15
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        rows.append({"pid": int(parts[0]), "parent": int(parts[1]), "cmd": parts[2]})
    return rows


def _ghlab_processes(table: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The python processes that are a ghlab daemon or an MCP server.

    A venv `python.exe` is a launcher that re-execs the real interpreter, so a single
    daemon shows up twice: the shim (the pid a pidfile names) and its child (the one
    holding the port and the project lock).  Both are returned, because both have to go.
    """
    rows = _process_table() if table is None else table
    found: list[dict[str, Any]] = []
    for row in rows:
        cmd = str(row.get("cmd") or "")
        if "ghlab" not in cmd:
            continue
        if "serve" not in cmd and "mcp" not in cmd:
            continue
        words = cmd.split()
        port = 0
        project_dir = ""
        for index, word in enumerate(words):
            nxt = words[index + 1] if index + 1 < len(words) else ""
            if word == "--port" and nxt.isdigit():
                port = int(nxt)
            elif word.startswith("--port=") and word.split("=", 1)[1].isdigit():
                port = int(word.split("=", 1)[1])
            elif word == "--project-dir" and nxt and not nxt.startswith("--"):
                project_dir = nxt
            elif word.startswith("--project-dir="):
                project_dir = word.split("=", 1)[1]
        found.append(
            {
                "pid": int(row["pid"]),
                "parent": int(row.get("parent") or 0),
                "role": "mcp" if "mcp" in cmd else "serve",
                "port": port,
                "project_dir": project_dir,
            }
        )
    return found


def _descendants(pid: int, table: list[dict[str, Any]]) -> list[int]:
    """Every pid below `pid`, parents first (a shim's child is the real work)."""
    kids: list[int] = []
    frontier = {pid}
    while frontier:
        nxt: set[int] = set()
        for row in table:
            if row["parent"] in frontier and row["pid"] not in kids and row["pid"] != pid:
                kids.append(row["pid"])
                nxt.add(row["pid"])
        frontier = nxt
    return kids


def _kill_tree(pid: int, table: list[dict[str, Any]] | None = None) -> str:
    """Kill a process and everything it spawned.

    Killing only the pid a pidfile names leaves the real interpreter running: it keeps
    the port bound and the project lock held, and the next `ghlab start` reports a lock
    error that reads like a corrupted project.  That is what "stray python" was.
    """
    rows = _process_table() if table is None else table
    kids = _descendants(pid, rows)
    how = _terminate_one(pid)
    for kid in kids:
        _terminate_one(kid)
    return how


def _terminate(pid: int) -> str:
    """Backwards-compatible name for `_kill_tree` (older call sites and tests)."""
    return _kill_tree(pid)


def _recorded_pids(procs: list[dict[str, Any]]) -> set[int]:
    """Every pid a pidfile in play names: configured projects and ad-hoc --project-dir.

    `doctor` and `stop --all` both need this, and reading only the configured projects
    made a daemon started with `--project-dir` look like a leftover.
    """
    paths = [
        Path(t.project_dir).expanduser() / ".ghlab.pid" for t in projects(load_config()).values()
    ]
    for proc in procs:
        if proc.get("project_dir"):
            paths.append(Path(proc["project_dir"]).expanduser() / ".ghlab.pid")
    pids: set[int] = set()
    for path in paths:
        pid = _pidfile(path).get("pid")
        if pid:
            pids.add(int(pid))
    for pid in list(pids):
        pids.update(_descendants(pid, procs))
    # the venv launcher and the interpreter it re-execs are one daemon on one port:
    # the pidfile names one of them, and the other is not a leftover
    ports = {p["port"] for p in procs if p["port"] and p["pid"] in pids}
    pids.update(p["pid"] for p in procs if p["port"] and p["port"] in ports)
    return pids


def _strays(procs: list[dict[str, Any]], known: set[int]) -> list[dict[str, Any]]:
    """ghlab processes whose pid and parent are in no pidfile: leftovers."""
    return [p for p in procs if p["pid"] not in known and p["parent"] not in known]


def _stop_all() -> int:
    """Stop every daemon and every MCP server on this machine, recorded or not.

    Orphans are the reason this exists: a `serve` whose pidfile was lost (ad-hoc
    --project-dir, a killed terminal) answers on its port and blocks the project lock,
    and nothing in the CLI would name it.
    """
    labels: dict[int, str] = {}
    pid_paths: list[Path] = []
    seen_paths: set[str] = set()

    def add_pidfile(path: Path, label: str, known_pids: set[int] | None = None) -> None:
        if str(path) in seen_paths:
            return
        seen_paths.add(str(path))
        pid_paths.append(path)
        pid = int(_pidfile(path).get("pid") or 0)
        # A pidfile can outlive its process, and Windows reuses pids: killing whatever
        # now wears that number is how a tool stops something it does not own.  When the
        # process table is readable, trust it over the file.
        if known_pids is not None and pid not in known_pids:
            return
        if pid and pid not in labels:
            labels[pid] = label

    table = _process_table()
    procs = _ghlab_processes(table)
    # Only pids we can identify as ghlab's own are safe to kill; an unreadable table
    # means "cannot tell", and then the pidfile is all we have.
    known_pids = {int(proc["pid"]) for proc in procs} if table else None
    for name, target in projects(load_config()).items():
        add_pidfile(
            Path(target.project_dir).expanduser() / ".ghlab.pid", f"daemon {name}", known_pids
        )
    # A daemon started with an ad-hoc `--project-dir` is not in the config, but it did
    # write its pidfile there -- that file is how we can name it instead of calling it
    # a stray (it is not lost; it is just not registered).
    for proc in procs:
        where = str(proc.get("project_dir") or "")
        if not where:
            continue
        path = Path(where).expanduser() / ".ghlab.pid"
        add_pidfile(path, f"daemon {path.parent.name}", known_pids)
    # Two processes can be one daemon: the venv launcher and the interpreter it
    # re-execs share a command line and a port, and either one may be the pid the
    # pidfile recorded.  Calling the other one a stray sends the reader hunting.
    ports = {
        proc["port"]: labels[int(proc["pid"])]
        for proc in procs
        if proc["port"] and int(proc["pid"]) in labels
    }
    for proc in procs:
        pid = int(proc["pid"])
        if pid in labels:
            continue
        at = f":{proc['port']}" if proc["port"] else ""
        if proc["port"] in ports:
            kind = "same daemon"
        elif proc["parent"] in labels:
            kind = "child"
        else:
            kind = "stray"
        labels[pid] = f"{proc['role']}{at} ({kind})"
    if not labels:
        print("ghlab: nothing to stop")
        return 0
    killed = 0
    for pid, label in sorted(labels.items()):
        how = _kill_tree(pid)
        killed += how == "killed"
        print(f"  {how:<8} pid {pid:<7} {label}")
    for path in pid_paths:
        path.unlink(missing_ok=True)
    print(f"ghlab: {killed} process(es) stopped of {len(labels)}")
    return 0


def cmd_stop(args) -> int:
    if getattr(args, "all", False):
        return _stop_all()
    host, port = args.host, args.port
    explicit = getattr(args, "project_dir", None)
    pid_path = Path(explicit).expanduser() / ".ghlab.pid" if explicit else _pidfile_by_port(port)
    client = Client(f"http://{host}:{port}/")
    # Ask the daemon first: it reports the pid of the interpreter that is really
    # working, while the pidfile names the venv shim in front of it.
    info = _daemon_info(host, port)
    pid = int(info.get("pid") or 0) if info.get("service") == "ghlab" else 0
    if not pid and pid_path is not None and pid_path.exists():
        pid = int(_pidfile(pid_path).get("pid") or 0)
    if not pid:
        owner = _port_owner(host, port)
        pid = int(owner) if owner else 0
    if not pid:
        print(f"ghlab: nothing listening on {host}:{port}")
        if pid_path is not None and pid_path.exists():
            pid_path.unlink(missing_ok=True)
            print("ghlab: removed the stale pidfile")
        return 0
    how = _kill_tree(pid)
    if how == "gone":
        print(f"ghlab: pid {pid} already gone")
    elif how == "denied":
        print(f"ghlab: cannot signal pid {pid}", file=sys.stderr)
        return 1
    else:
        print(f"ghlab: signalled pid {pid} (and anything it spawned)")
    for _ in range(30):
        if not client.alive():
            break
        time.sleep(0.5)
    if client.alive():
        # something still answers: name it, then try once more without the table walk
        left = [p for p in _ghlab_processes() if p["role"] == "serve" and p["port"] in (0, port)]
        for proc in left:
            _kill_tree(int(proc["pid"]), table=[])
        for _ in range(20):
            if not client.alive():
                break
            time.sleep(0.25)
    if pid_path is not None and not client.alive():
        pid_path.unlink(missing_ok=True)
    if client.alive():
        pids = ", ".join(str(p["pid"]) for p in left) or "unknown pid"
        print(
            f"ghlab: {host}:{port} is still answering ({pids}); try `ghlab stop --all`",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_status(args) -> int:
    # --url / GHLAB_URL wins: a daemon on another port is exactly what status is for
    client = Client(args.url or f"http://{args.host}:{args.port}/")
    pid_path = Path(args.project_dir).expanduser() / ".ghlab.pid"
    want = session.code_stamp()
    try:
        info = client.call("ping")
    except Exception as ex:  # noqa: BLE001
        print(f"ghlab: down ({type(ex).__name__}: {ex})")
        return 1
    local = _pidfile(pid_path)
    info["url"] = client.url
    # the daemon knows its own stamp; the pidfile only matters for a daemon too old to
    # report one (and for a project started from another directory than --url names)
    running = info.get("stamp") or local.get("stamp")
    info["code"] = {
        "running": running,
        "installed": want,
        "stale": bool(running) and running != want,
    }
    if args.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0
    code = info["code"]
    state = "STALE (restart with `ghlab start`)" if code["stale"] else "current"
    busy = info.get("busy") or {}
    tail = f"  busy={busy['cmd']} {busy.get('elapsed_s')}s" if busy else ""
    print(
        f"up  {client.url}  project={info.get('project')}  "
        f"binaries={info.get('binaries')}  loaded={len(info.get('loaded') or [])}  "
        f"code={code['running'] or 'unknown'} [{state}]{tail}"
    )
    return 0


# --------------------------------------------------------------------- parser


class _Parser(argparse.ArgumentParser):
    """ArgumentParser that suggests a command on a typo instead of dumping 40 choices."""

    # filled by build_parser: the grouped listing and the tests both read it
    command_help: dict[str, str]

    def error(self, message: str) -> NoReturn:
        import difflib

        choices: list[str] = []
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                choices = list(action.choices)
        hit = difflib.get_close_matches(
            message.split("'")[1] if "'" in message else "", choices, n=2
        )
        if hit and "invalid choice" in message:
            message = f"unknown command (did you mean {', '.join(hit)}?)"
        super().error(message)


# What each command is for, in the order a session needs them.  The text of each
# entry comes from the subparser's own `help=`, so this table only has to stay
# complete (a test asserts that) and the two can never disagree.
_HELP_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "the machine and the daemon",
        ("setup", "doctor", "selftest", "projects", "serve", "start", "stop", "status"),
    ),
    (
        "questions (read-only)",
        (
            "ping",
            "binaries",
            "info",
            "functions",
            "decompile",
            "strings",
            "imports",
            "exports",
            "names",
            "symbols",
            "vtable",
            "vtables",
            "xrefs",
            "bytes",
            "disasm",
            "scan",
            "offsets",
            "struct",
            "structs",
            "types",
            "graph",
            "digest",
            "find",
            "index",
            "map",
            "notes",
            "journal",
            "overview",
            "audit",
            "report",
            "verify",
            "emulate",
            "decrypt",
            "diff",
            "search",
            "similar",
            "cross-xref",
            "slice",
            "campaign",
            "family",
            "use",
        ),
    ),
    (
        "changes (they write the project)",
        (
            "import",
            "analyze",
            "rename",
            "set-var",
            "comment",
            "bookmark",
            "note",
            "patch",
            "revert",
            "set-type",
            "fid",
            "pdb",
        ),
    ),
    ("long jobs and interfaces", ("job", "cancel", "run", "mcp")),
)


def _friendly(message: str) -> str:
    """The daemon prefixes errors with the Java/Python class; drop it when it is noise.

    `ghlab: ValueError: unknown group 'dll'` reads like a crash.  Anything a user can
    act on loses the class; an unexpected one keeps it, plus GHLAB_DEBUG=1 shows the
    remote trace.
    """
    head, sep, rest = message.partition(": ")
    if not sep or head not in _CALM_ERRORS:
        return message
    rest = rest.strip()
    if len(rest) > 1 and rest[0] == rest[-1] == '"':
        rest = rest[1:-1]
    return rest or message


_CALM_ERRORS = (
    "ValueError",
    "KeyError",
    "FileNotFoundError",
    "PermissionError",
    "TimeoutError",
    "IsADirectoryError",
    "ProtocolError",
)


def _shape_hint(cmd: str, message: str) -> str:
    """After "missing ['target']", show the command's shape: one line, no --help round trip."""
    low = message.lower()
    if (
        "missing [" not in low
        and "unknown parameter" not in low
        and "takes no parameters" not in low
    ):
        return ""
    from . import protocol  # local: cli.py keeps protocol imports inside handlers

    spec = protocol.SPECS.get(cmd)
    if spec is None:
        return ""
    words = [f"{p}=..." for p in spec.required]
    words += [f"[{p}=...]" for p in spec.optional[:6]]
    spelling = cmd.replace("_", "-")
    return f"  shape: ghlab {spelling} {' '.join(words)}   (ghlab {spelling} --help)"


def _grouped_help(helps: dict[str, str]) -> str:
    """The `--help` tail: commands by what they do, then a few real invocations."""
    names = list(helps)
    width = max([len(n) for n in names] + [12])
    lines = ["commands by what they are for:", ""]
    for title, group in _HELP_GROUPS:
        lines.append(f"{title}")
        for name in group:
            head = f"  {name:<{width}}  "
            wrapped = textwrap.wrap(helps.get(name, ""), 78 - len(head)) or [""]
            lines.append(head + wrapped[0])
            lines.extend(" " * len(head) + rest for rest in wrapped[1:])
        lines.append("")
    lines.extend(
        [
            "examples:",
            "  ghlab setup --ghidra C:/ghidra_12.2_PUBLIC --project C:/re/proj",
            "  ghlab start; ghlab import notepad.exe; ghlab functions notepad.exe -q crypt",
            "  ghlab decompile notepad.exe -t 140001230 --json",
            "  ghlab job analyze notepad.exe -a full=yes; ghlab job --id j1; ghlab cancel j1",
            "  ghlab patch notepad.exe 0x140001230 '90 90'; ghlab revert notepad.exe --all",
            "",
            "aliases: set_type = set-type, cross_xref = cross-xref (protocol spellings)",
            "binary '-' means the program picked by `ghlab use`; --json works anywhere",
            "on the line and prints the daemon's reply untouched; GHLAB_URL picks the daemon.",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    common = _Parser(add_help=False)
    common.add_argument("--url", default=os.environ.get("GHLAB_URL"))
    common.add_argument("--json", action="store_true", help="emit raw JSON")
    common.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SECS",
        help=(
            "how long to wait for this one call (default: GHLAB_TIMEOUT, else 300); "
            "raise it for a cold `import`/`analyze` of a big binary"
        ),
    )

    # Defaults come from `ghlab setup` so a fresh shell (or an agent) needs no flags;
    # anything typed on the command line still wins.
    cfg = load_config()
    daemon = _Parser(add_help=False)
    home = _default_target(cfg)
    home_url = urllib.parse.urlsplit(home.url)
    daemon.add_argument("--host", default=home_url.hostname or cfg.get("host") or DEFAULT_HOST)
    daemon.add_argument("--port", type=_int_arg, default=home_url.port or default_port())
    daemon.add_argument("--project-dir", default=home.project_dir or default_project_dir())
    daemon.add_argument(
        "--project-name", default=home.project_name or home.name or default_project_name()
    )

    ap = _Parser(
        prog="ghlab",
        description="Warm Ghidra bridge: persistent headless Ghidra behind a JSON API.",
    )
    ap.add_argument("--version", action="version", version=f"ghlab {__version__}")
    ap.formatter_class = argparse.RawDescriptionHelpFormatter
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="<command>")

    p = sub.add_parser("serve", parents=[daemon], help="run the daemon in the foreground")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("start", parents=[daemon], help="start the daemon detached")
    p.add_argument("--wait", type=_int_arg, default=120)
    p.set_defaults(func=cmd_start)

    # `stop` declares its own copies of these three options instead of taking the
    # `daemon` parent: parents=[] shares the *action objects*, so a
    # set_defaults(project_dir=None) here rewrote the default for serve, start,
    # status and doctor as well (it did, and `ghlab start` then passed None on the
    # child's command line). No inherited default matters here: `stop --port 8766`
    # must not read another project's pidfile and kill that daemon instead (that
    # bug killed a WPS daemon once).
    p = sub.add_parser("stop", help="stop a detached daemon")
    p.add_argument("--host", default=cfg.get("host") or DEFAULT_HOST)
    p.add_argument("--port", type=_int_arg, default=default_port())
    p.add_argument("--project-dir", help="stop this project's daemon (default: by --port)")
    p.add_argument(
        "--all",
        action="store_true",
        help="stop every daemon and stray ghlab process on this machine",
    )
    p.set_defaults(func=cmd_stop)

    p = sub.add_parser("status", parents=[common, daemon], help="daemon health")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("setup", parents=[common], help="remember this machine's Ghidra + project")
    p.add_argument("--ghidra", help="Ghidra install folder (contains support/analyzeHeadless)")
    p.add_argument("--project-dir", dest="cfg_project_dir", help="where the Ghidra project lives")
    p.add_argument("--project-name", dest="cfg_project_name", help="Ghidra project name")
    p.add_argument("--port", type=_int_arg, dest="cfg_port", help="daemon port")
    p.add_argument("--add-project", metavar="NAME", help="register another project (needs --port)")
    p.add_argument("--add-port", type=_int_arg, help="port of the project being added")
    p.add_argument("--remove-project", metavar="NAME", help="forget a registered project")
    p.add_argument("--default-project", metavar="NAME", help="which project bare commands use")
    p.add_argument(
        "--discover",
        nargs="*",
        metavar="DIR",
        help="find Ghidra projects (*.gpr + *.rep) under DIR (default: ~/re) and register them",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="with --discover: only list what was found; with --install-mcp: write nothing",
    )
    p.add_argument(
        "--print-mcp",
        nargs="?",
        const="all",
        choices=["all", *sorted(_MCP_CLIENTS)],
        metavar="CLIENT",
        help="print the MCP config for one agent client (default: all of them) and exit",
    )
    p.add_argument(
        "--install-mcp",
        nargs="?",
        const="all",
        choices=["all", *sorted(_MCP_CLIENTS)],
        metavar="CLIENT",
        help="write the MCP entry into the config files of installed clients (default: all found)",
    )
    p.add_argument(
        "--install-skill",
        action="store_true",
        help="copy the packaged SKILL.md into ~/.agents/skills/ghlab/ (offline, no client needed)",
    )
    p.add_argument(
        "--wheels",
        action="store_true",
        help="install jpype1/pyghidra from the Ghidra bundle's own wheels (--no-index, no network)",
    )
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser(
        "projects", parents=[common], help="list configured projects, their daemons and binaries"
    )
    p.add_argument("--refresh", action="store_true", help="drop the cached binary lists")
    p.set_defaults(func=cmd_projects, json=False, refresh=False)

    p = sub.add_parser(
        "doctor",
        parents=[daemon],
        help="check this machine: Ghidra, JDK, pyghidra, daemon, project dir",
    )
    p.add_argument("--url", help="daemon URL to probe (default: GHLAB_URL or host:port)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser(
        "selftest",
        help="run this checkout's test suite here (--live adds a throwaway daemon)",
    )
    p.add_argument("--live", action="store_true", help="also run the end-to-end tier (~30s)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--timeout", type=_int_arg, default=1800, help="per-tier timeout in seconds")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("ping", parents=[common], help="daemon + project summary")
    p.set_defaults(func=lambda a: _call(a, "ping"))

    p = sub.add_parser("binaries", parents=[common], help="list programs")
    p.set_defaults(func=lambda a: _call(a, "binaries"))

    p = sub.add_parser(
        "import", parents=[common], help="import + analyze a binary (base/language/no-analyze)"
    )
    p.add_argument("path")
    p.add_argument("--no-analyze", action="store_true")
    p.add_argument("--base", default=None, help="load at this image base, e.g. 0x8000000")
    p.add_argument(
        "--language",
        default=None,
        help="force the language, e.g. x86:LE:32:default (see --show-loaders)",
    )
    p.add_argument("--cspec", default=None, help="compiler spec, e.g. gcc or windows")
    p.add_argument("--name", default=None, help="store under this name instead of the file name")
    p.add_argument("--overwrite", action="store_true", help="replace an existing program")
    p.add_argument(
        "--show-loaders",
        action="store_true",
        help="list the (loader, language, cspec) triples Ghidra offers for this file",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "import",
            {
                "path": a.path,
                "analyze": not a.no_analyze,
                "base": a.base,
                "language": a.language,
                "cspec": a.cspec,
                "name": a.name,
                "overwrite": a.overwrite,
                "show_loaders": a.show_loaders,
            },
        ),
    )

    p = sub.add_parser("analyze", parents=[common], help="re-analyze everything or one address")
    p.add_argument("binary")
    p.add_argument(
        "--addr",
        dest="addr",
        action="append",
        default=[],
        metavar="ADDR",
        help="disassemble and create the function here (repeatable)",
    )
    p.add_argument("--full", action="store_true", help="run the whole auto-analysis again")
    p.set_defaults(
        func=lambda a: _call(a, "analyze", {"binary": a.binary, "addr": a.addr, "full": a.full})
    )

    p = sub.add_parser("info", parents=[common], help="program metadata")
    p.add_argument("binary")
    p.set_defaults(func=lambda a: _call(a, "info", {"binary": a.binary}))

    p = sub.add_parser("functions", parents=[common], help="list functions")
    p.add_argument("binary")
    # -q is what `strings` and `names` use for the same idea; keep both
    p.add_argument(
        "-m", "-q", "--match", "--query", dest="match", default=None, help="regex on function name"
    )
    p.add_argument("-n", "--limit", type=_int_arg, default=60)
    # "which function owns this address" used to require `-n 200000` plus a bisect:
    # the roster is paged at 60 by default, so a too-small -n silently answered
    # with an unrelated early function. One address, one answer.
    p.add_argument(
        "-a",
        "--at",
        "--addr",
        dest="at",
        default=None,
        metavar="ADDR",
        help="the function whose body contains ADDR",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "functions",
            {"binary": a.binary, "match": a.match, "limit": a.limit, "at": a.at},
        )
    )

    p = sub.add_parser("decompile", parents=[common], help="decompile one or many functions")
    p.add_argument("binary")
    p.add_argument("-t", "--target", action="append", default=[], help="symbol or 0xaddr")
    p.add_argument("-m", "--match", default=None, help="regex: decompile every matching function")
    p.add_argument("-g", "--grep", default=None, help="keep only lines matching this regex")
    p.add_argument("-n", "--limit", type=_int_arg, default=25, help="max functions")
    p.add_argument("--max-lines", type=_int_arg, default=0)
    p.add_argument("--line-from", type=_int_arg, default=0, help="first line of a long function")
    p.add_argument("--line-to", type=_int_arg, default=0, help="last line (default: end)")
    p.add_argument("--context", type=_int_arg, default=0, help="lines around each --grep hit")
    p.add_argument("--refresh", action="store_true", help="ignore the decompiler cache")
    p.add_argument("--sig", action="store_true", help="signatures only (no decompiler)")
    p.add_argument("--code", action="store_true", help="include full source even when grepping")
    p.add_argument("--callees", action="store_true")
    p.add_argument("--callers", action="store_true")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "decompile",
            {
                "binary": a.binary,
                "targets": a.target or None,
                "match": a.match,
                "grep": a.grep,
                "limit": a.limit,
                "max_lines": a.max_lines,
                "sig": a.sig,
                "line_from": a.line_from,
                "line_to": a.line_to,
                "context": a.context,
                "include_code": (
                    True if (a.code or a.max_lines or a.line_from or a.line_to) else None
                ),
                "include_callees": a.callees,
                "include_callers": a.callers,
            },
        )
    )

    p = sub.add_parser(
        "search", parents=[common], help="grep the decompiled source of a whole program"
    )
    p.add_argument("binary")
    p.add_argument("regex", help="regex over decompiled C, case-insensitive")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="max matching functions")
    p.add_argument("--context", type=_int_arg, default=0, help="lines around each hit")
    p.add_argument("--refresh", action="store_true", help="ignore and rebuild the cache")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "search",
            {
                "binary": a.binary,
                "regex": a.regex,
                "limit": a.limit,
                "context": a.context,
                "refresh": a.refresh,
            },
        )
    )

    p = sub.add_parser("imports", parents=[common], help="imports with callers and risk group")
    p.add_argument("binary")
    p.add_argument("-m", "--match", help="regex on import or library name")
    p.add_argument("-q", "--query", help="alias for --match")
    p.add_argument("--group", help="only this risk group (inject, network, file, ...)")
    p.add_argument("-n", "--limit", type=_int_arg, default=0, help="max rows (0 = all)")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "imports",
            {
                "binary": a.binary,
                "match": a.match,
                "query": a.query,
                "group": a.group,
                "limit": a.limit,
            },
        )
    )

    p = sub.add_parser("exports", parents=[common], help="exported entries, demangled")
    p.add_argument("binary")
    p.add_argument("-m", "--match", help="regex on the mangled or demangled name")
    p.add_argument("-q", "--query", help="alias for --match")
    p.add_argument("-n", "--limit", type=_int_arg, default=0, help="max rows (0 = all)")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "exports",
            {
                "binary": a.binary,
                "match": a.match,
                "query": a.query,
                "limit": a.limit,
            },
        )
    )

    p = sub.add_parser("names", parents=[common], help="method names from assertion strings")
    p.add_argument("binary")
    p.add_argument("-q", "--query", help="regex on the recovered name")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="max rows")
    p.add_argument("--min-len", type=_int_arg, default=12, help="shortest printable run to consider")
    p.add_argument("--refresh", action="store_true", help="rebuild the cached table")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "names",
            {
                "binary": a.binary,
                "query": a.query,
                "limit": a.limit,
                "min_len": a.min_len,
                "refresh": a.refresh,
            },
        )
    )

    p = sub.add_parser("symbols", parents=[common], help="search the symbol table")
    p.add_argument("binary")
    p.add_argument("-q", "--query", help="regex over the name or its class namespace")
    p.add_argument("-k", "--kind", help="regex over the kind (Function, Label, Class, ...)")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="max rows")
    p.add_argument("--offset", type=_int_arg, default=0, help="skip this many matches")
    p.add_argument("--refresh", action="store_true", help="rebuild the cached symbol table")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "symbols",
            {
                "binary": a.binary,
                "query": a.query,
                "kind": a.kind,
                "limit": a.limit,
                "offset": a.offset,
                "refresh": a.refresh,
            },
        )
    )

    p = sub.add_parser(
        "vtable",
        parents=[common],
        help="dump a vtable's slots with its RTTI class, or find who holds a function",
    )
    p.add_argument("binary")
    p.add_argument("target", nargs="?", help="vtable address, or a class-name regex")
    p.add_argument(
        "-f", "--func", dest="vfunc", help="instead: which vtables contain this function"
    )
    p.add_argument("-n", "--limit", type=_int_arg, default=64, help="max slots per table")
    p.add_argument("--matches", type=_int_arg, default=8, help="max tables to dump")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "vtable",
            {
                "binary": a.binary,
                "target": a.target,
                "func": a.vfunc,
                "limit": a.limit,
                "matches": a.matches,
            },
        )
    )

    p = sub.add_parser(
        "vtables",
        parents=[common],
        help="index every vtable in one scan: class -> slots, or slot -> classes",
    )
    p.add_argument("binary")
    p.add_argument("-c", "--class", dest="vclass", help="regex over the RTTI class name")
    p.add_argument("-f", "--func", dest="vfunc", help="instead: which tables hold this function")
    p.add_argument("-n", "--limit", type=_int_arg, default=50, help="max tables")
    p.add_argument("--slots", type=_int_arg, help="max slots per table (default: all with -c)")
    p.add_argument(
        "--slot",
        dest="slot_off",
        type=_int_arg,
        help="one slot offset in bytes (e.g. 0x110): who implements it, ranked by table count",
    )
    p.add_argument("--min-slots", dest="min_slots", type=_int_arg, help="ignore shorter runs")
    p.add_argument("--refresh", action="store_true", help="rebuild the cached index")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "vtables",
            {
                "binary": a.binary,
                "class": a.vclass,
                "func": a.vfunc,
                "limit": a.limit,
                "slots": a.slots,
                "slot": a.slot_off,
                "min_slots": a.min_slots,
                "refresh": a.refresh,
            },
        )
    )

    p = sub.add_parser("use", help="set/show the focus binary (then pass '-' as binary)")
    p.add_argument("binary", nargs="?", help="program name, e.g. notepad.exe")
    p.set_defaults(func=cmd_use)

    p = sub.add_parser(
        "offsets", parents=[common], help="which parameter each struct offset belongs to"
    )
    p.add_argument("binary")
    p.add_argument("target", help="function name or address")
    p.add_argument("--offset", default=None, help="only this offset, e.g. 0x178")
    p.add_argument("-n", "--limit", type=_int_arg, default=120)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "offsets",
            {"binary": a.binary, "target": a.target, "offset": a.offset, "limit": a.limit},
        ),
    )

    p = sub.add_parser(
        "fid",
        parents=[common],
        help="name library functions with FunctionID (.fidb) databases",
    )
    p.add_argument("binary", nargs="?", default=None)
    p.add_argument("--list", action="store_true", help="show the .fidb libraries Ghidra would use")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="renames to print")
    p.set_defaults(
        func=lambda a: _call(a, "fid", {"binary": a.binary, "list": a.list, "limit": a.limit}),
    )

    p = sub.add_parser(
        "struct",
        parents=[common],
        help="infer a C struct from one function's [base+offset] accesses",
    )
    p.add_argument("binary")
    p.add_argument("target", help="function name or address")
    p.add_argument("--base", default=None, help="base variable (default: the busiest parameter)")
    p.add_argument("--offset", default=None, help="only this field, e.g. 0x18")
    p.add_argument("--name", default=None, help="type name (default: <fn>_<base>_t)")
    p.add_argument("--types", default=None, help="override widths, e.g. 0x18=float,0x20=void *")
    p.add_argument(
        "--fields", default=None, help="name+type fields, e.g. 0x18=refcount:int,0x20=next:Foo *"
    )
    p.add_argument("--pointer", default=None, help="offsets that are pointers, e.g. 0x20,0x28")
    p.add_argument("--create", action="store_true", help="install the type in the program")
    p.add_argument("-n", "--limit", type=_int_arg, default=200)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "struct",
            {
                "binary": a.binary,
                "target": a.target,
                "base": a.base,
                "offset": a.offset,
                "name": a.name,
                "types": a.types,
                "fields": a.fields,
                "pointer": a.pointer,
                "create": a.create,
                "limit": a.limit,
            },
        ),
    )

    p = sub.add_parser(
        "structs", parents=[common], help="read back the structs installed in the program"
    )
    p.add_argument("binary")
    p.add_argument("-q", "--query", default=None, help="regex on the struct name")
    p.add_argument("-n", "--limit", type=_int_arg, default=100)
    p.set_defaults(
        func=lambda a: _call(
            a, "structs", {"binary": a.binary, "query": a.query, "limit": a.limit}
        )
    )

    p = sub.add_parser(
        "scan", parents=[common], help="field-offset displacement search, or a byte pattern"
    )
    p.add_argument("binary")
    p.add_argument("offset", nargs="?", default=None, help="displacement, e.g. 0x54")
    p.add_argument(
        "--hex",
        default=None,
        help="byte pattern with ?? wildcards instead of an offset, e.g. '48 8B ?? 05'",
    )
    p.add_argument("--range", default=None, help="0xSTART-0xEND to limit the sweep")
    p.add_argument("--func", dest="in_func", default=None, help="limit to one function")
    p.add_argument("-n", "--limit", type=_int_arg, default=60)
    p.add_argument("--op", default=None, help="regex on the mnemonic, e.g. ^MOV")
    p.add_argument("--stack", action="store_true", help="also match [RSP]/[RBP] locals")
    p.add_argument(
        "--imm",
        default=None,
        help=(
            "immediate to match: a filter when offset=<n> is given (4, 0x4 or 0..5), "
            "or a sweep of its own when it is not (scan --imm 0xe0000041)"
        ),
    )
    p.add_argument(
        "--writes",
        action="store_true",
        help="only instructions that write the field (offset in the destination operand)",
    )
    p.add_argument(
        "--sequence",
        action="store_true",
        help="require the listed offsets in this order inside one window (finds struct copies)",
    )
    p.add_argument(
        "--window",
        type=_int_arg,
        default=32,
        help="instructions allowed between the offsets (default 32)",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "scan",
            {
                "binary": a.binary,
                "offset": a.offset,
                "hex": a.hex,
                "range": a.range,
                "func": a.in_func,
                "limit": a.limit,
                "op": a.op,
                "stack": a.stack,
                "imm": a.imm,
                "writes": a.writes,
                "sequence": a.sequence,
                "window": a.window,
            },
        ),
    )

    p = sub.add_parser("xrefs", parents=[common], help="references to address/function")
    p.add_argument("binary")
    p.add_argument("target", nargs="+")
    p.set_defaults(func=lambda a: _call(a, "xrefs", {"binary": a.binary, "targets": a.target}))

    p = sub.add_parser("strings", parents=[common], help="string data, and who reads it")
    p.add_argument("binary")
    p.add_argument("-q", "--query", help="substring to look for")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="max rows")
    p.add_argument("--offset", help="start of the range to scan")
    p.add_argument("--refs", action="store_true", help="also report which functions read each one")
    p.add_argument("--refresh", action="store_true", help="rebuild the cached table")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "strings",
            {
                "binary": a.binary,
                "query": a.query,
                "limit": a.limit,
                "offset": a.offset,
                "refs": a.refs,
                "refresh": a.refresh,
            },
        )
    )

    p = sub.add_parser("bytes", parents=[common], help="raw memory")
    p.add_argument("binary")
    p.add_argument("addr")
    p.add_argument("--size", type=_int_arg, default=64, help="bytes to read (capped at 65536)")
    p.set_defaults(
        func=lambda a: _call(a, "bytes", {"binary": a.binary, "addr": a.addr, "size": a.size})
    )

    p = sub.add_parser("disasm", parents=[common], help="instructions (listing text)")
    p.add_argument("binary")
    p.add_argument("-t", "--target", help="function name or 0xaddr to start at")
    p.add_argument("-a", "--addr", help="start address (when there is no target)")
    p.add_argument("-n", "--count", type=_int_arg, default=48, help="instructions (capped at 4096)")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "disasm",
            {"binary": a.binary, "target": a.target, "addr": a.addr, "count": a.count},
        )
    )

    p = sub.add_parser("rename", parents=[common], help="rename a function")
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument("new")
    p.set_defaults(
        func=lambda a: _call(a, "rename", {"binary": a.binary, "target": a.target, "new": a.new})
    )

    p = sub.add_parser(
        "set-var", parents=[common], help="rename a decompiler local/parameter in a function"
    )
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument("old", help="current variable name, e.g. local_18 or param_1")
    p.add_argument("new", help="new C identifier")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "set_var",
            {"binary": a.binary, "target": a.target, "old": a.old, "new": a.new},
        )
    )

    p = sub.add_parser("comment", parents=[common], help="set a comment")
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument("text")
    p.add_argument("--type", default="plate")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "comment",
            {"binary": a.binary, "target": a.target, "text": a.text, "type": a.type},
        )
    )

    p = sub.add_parser("graph", parents=[common], help="call tree, optionally rendered")
    p.add_argument("--format", choices=("dot", "mermaid", "svg"), help="render instead of text")
    p.add_argument("--out", help="write the rendered graph here (svg/dot/mermaid)")
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument("-d", "--depth", type=_int_arg, default=2)
    p.add_argument("--direction", choices=("calling", "called"), default="calling")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "graph",
            {
                "binary": a.binary,
                "target": a.target,
                "depth": a.depth,
                "direction": a.direction,
                "format": a.format,
                "out": a.out,
            },
        )
    )
    p = sub.add_parser("diff", parents=[common], help="compare two programs in the project")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument(
        "-m", "--match", default=None, help="regex over function names (applied to both)"
    )
    p.add_argument("-n", "--limit", type=_int_arg, default=25)
    p.add_argument(
        "--min-score",
        dest="min_score",
        type=float,
        default=0.55,
        help="similarity floor for the last-resort matcher (0-1)",
    )
    p.add_argument(
        "--detail",
        type=_int_arg,
        default=0,
        help="include an instruction-level diff for N changed functions",
    )
    p.add_argument(
        "--semantic",
        action="store_true",
        help="also diff what the binaries are made of: imports, strings, constants",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "diff",
            {
                "a": a.a,
                "b": a.b,
                "match": a.match,
                "limit": a.limit,
                "min_score": a.min_score,
                "detail": a.detail,
                "semantic": a.semantic,
            },
        )
    )

    p = sub.add_parser("emulate", parents=[common], help="run a function on the P-code emulator")
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument(
        "--arg",
        dest="args",
        action="append",
        default=[],
        metavar="V",
        help='repeatable: 123, 0x40, "text", L"wide text", null (string args are placed in memory)',
    )
    p.add_argument("--max-insns", type=_int_arg, default=200000)
    p.add_argument("--ms", type=_int_arg, default=5000, help="wall-clock budget")
    p.add_argument(
        "--break",
        dest="breaks",
        action="append",
        default=[],
        metavar="ADDR",
        help="stop before this instruction (hex address or symbol; repeatable) and report registers",
    )
    p.add_argument(
        "--buffer",
        type=_int_arg,
        default=0,
        metavar="SIZE",
        help="reserve a zeroed output buffer (read back after the run; pass its address as an arg)",
    )
    p.add_argument(
        "--dump",
        dest="dump",
        action="append",
        default=[],
        metavar="ADDR[:SIZE]",
        help="read this memory range back afterwards (repeatable)",
    )
    p.add_argument(
        "--seed",
        dest="seed",
        action="append",
        default=[],
        metavar="ADDR=HEX",
        help="preload bytes into emulator memory before the run (repeatable)",
    )
    p.add_argument(
        "--stub",
        dest="stub",
        action="append",
        default=[],
        metavar="FN[ARGn=V]=RET",
        help=(
            "skip a call and pretend it returned RET, optionally only when the n-th "
            "integer argument equals V (repeatable, e.g. FUN_x[arg2=0xe000000b]=120)"
        ),
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "emulate",
            {
                "binary": a.binary,
                "target": a.target,
                "args": a.args,
                "max_insns": a.max_insns,
                "ms": a.ms,
                "breaks": a.breaks,
                "dump": a.dump,
                "buffer": a.buffer,
                "seed": a.seed,
                "stub": a.stub,
            },
        )
    )

    p = sub.add_parser("decrypt", parents=[common], help="break a small blob of ciphertext")
    p.add_argument("binary", nargs="?", help="read the blob from this program's memory")
    p.add_argument("--addr", help="address of the blob (with a binary)")
    p.add_argument("--len", type=_int_arg, default=64, help="bytes to read (default 64)")
    p.add_argument("--hex", help="ciphertext as hex, instead of reading memory")
    p.add_argument(
        "--ciphers",
        dest="ciphers",
        action="append",
        default=[],
        metavar="C",
        help="repeatable: xor, add, rot, utf16, base64 (default all)",
    )
    p.add_argument("--min-printable", dest="min_printable", type=float, default=0.85)
    p.add_argument("-n", "--limit", type=_int_arg, default=5)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "decrypt",
            {
                "binary": a.binary,
                "addr": a.addr,
                "len": a.len,
                "hex": a.hex,
                "ciphers": a.ciphers,
                "min_printable": a.min_printable,
                "limit": a.limit,
            },
        )
    )

    p = sub.add_parser("digest", parents=[common], help="one-shot triage report")
    p.add_argument("binary")
    p.add_argument("--top", type=_int_arg, default=8, help="how many call-graph hubs")
    p.add_argument("--strings", type=_int_arg, default=3, help="samples per string kind")
    p.set_defaults(
        func=lambda a: _call(a, "digest", {"binary": a.binary, "top": a.top, "strings": a.strings})
    )

    p = sub.add_parser("index", parents=[common], help="build or reuse the fact index")
    p.add_argument("binary")
    p.add_argument("--refresh", action="store_true", help="rebuild even if it looks fresh")
    p.set_defaults(func=lambda a: _call(a, "index", {"binary": a.binary, "refresh": a.refresh}))

    p = sub.add_parser("find", parents=[common], help="locate candidates by structure")
    p.add_argument("binary")
    p.add_argument(
        "-i",
        "--import",
        dest="import_",
        action="append",
        default=[],
        help="regex on imported symbol names (repeatable)",
    )
    p.add_argument(
        "-s", "--string", action="append", default=[], help="regex on string data (repeatable)"
    )
    p.add_argument(
        "-c", "--calls", action="append", default=[], help="regex on callee names (repeatable)"
    )
    p.add_argument("-n", "--limit", type=_int_arg, default=20)
    p.add_argument("--any", action="store_true", help="any filter instead of all")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "find",
            {
                "binary": a.binary,
                "import": a.import_ or None,
                "string": a.string or None,
                "calls": a.calls or None,
                "limit": a.limit,
                "any": a.any,
            },
        )
    )
    p = sub.add_parser("patch", parents=[common], help="overwrite bytes (a real patch)")
    p.add_argument("binary")
    p.add_argument("addr")
    p.add_argument("bytes", nargs="?", help="hex bytes, e.g. 9090 or '90 90'")
    p.add_argument("--nop", type=_int_arg, help="write N 0x90 bytes instead")
    p.add_argument("--expect", help="refuse unless the current bytes match this hex")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "patch",
            {
                "binary": a.binary,
                "addr": a.addr,
                "bytes": a.bytes,
                "nop": a.nop,
                "expect": a.expect,
            },
        )
    )

    p = sub.add_parser("revert", parents=[common], help="put back the bytes a patch overwrote")
    p.add_argument("binary")
    p.add_argument("addr", nargs="?", help="address to unwind (default: with --all, everything)")
    p.add_argument("--all", action="store_true", help="unwind every recorded patch, newest first")
    p.add_argument(
        "--force",
        action="store_true",
        help="restore even if the bytes changed since the patch",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "revert",
            {
                "binary": a.binary,
                "addr": a.addr,
                "all": a.all,
                "force": a.force,
            },
        )
    )

    # the daemon (and MCP) spell these with an underscore; both spellings work here
    p = sub.add_parser(
        "set-type",
        parents=[common],
        aliases=["set_type"],
        help="apply a prototype or a data type",
    )
    p.add_argument("binary")
    p.add_argument("target", help="function name/address, or a data address")
    p.add_argument("decl", help="'int f(char *s, unsigned n)' or 'char[64]' / 'void*'")
    p.set_defaults(
        func=lambda a: _call(
            a, "set_type", {"binary": a.binary, "target": a.target, "decl": a.decl}
        )
    )

    p = sub.add_parser("bookmark", parents=[common], help="Ghidra bookmarks")
    p.add_argument("binary")
    p.add_argument("--list", dest="action", action="store_const", const="list")
    p.add_argument("--remove", dest="action", action="store_const", const="remove")
    p.add_argument("--addr")
    p.add_argument("--target")
    p.add_argument("--type", default="Note", choices=list(session.BOOKMARK_TYPES))
    p.add_argument("--category")
    p.add_argument("--text", help="bookmark comment")
    p.add_argument("-n", "--limit", type=_int_arg, default=100)
    p.set_defaults(
        action="add",
        func=lambda a: _call(
            a,
            "bookmark",
            {
                "binary": a.binary,
                "action": a.action,
                "addr": a.addr,
                "target": a.target,
                "type": a.type,
                "category": a.category,
                "comment": a.text,
                "limit": a.limit,
            },
        ),
    )

    p = sub.add_parser("note", parents=[common], help="record a durable finding")
    p.add_argument("binary")
    p.add_argument("text", nargs="?", default=None, help="the finding; omit only with --delete")
    p.add_argument("--at", help="function name or address")
    p.add_argument("--tag", default="note", help="group findings (auth, crypto, bug, ...)")
    p.add_argument(
        "--delete", type=_int_arg, action="append", metavar="ID", help="retract findings by id"
    )
    p.add_argument(
        "-a",
        "--assert",
        dest="assert_",
        action="append",
        metavar="KIND=VALUE",
        help=(
            "checkable claim, e.g. const=0x41 / string=Autosave / import=RegSetValueExW / "
            "decomp='TypoTextNotify<65537>' (regex on the decompiled C; any kind also "
            "takes != for 'must not appear')"
        ),
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "note",
            {
                "binary": a.binary,
                "text": a.text,
                "at": a.at,
                "tag": a.tag,
                "assert": a.assert_,
                "delete": a.delete,
            },
        )
    )

    p = sub.add_parser("verify", parents=[common], help="re-check the claims of stored findings")
    p.add_argument("binary")
    p.add_argument("--id", action="append", type=_int_arg, help="only these note ids")
    p.set_defaults(func=lambda a: _call(a, "verify", {"binary": a.binary, "id": a.id}))

    p = sub.add_parser("map", parents=[common], help="run one op over many functions, keep hits")
    p.add_argument("binary")
    p.add_argument(
        "--from",
        dest="from_",
        default="all",
        help="all | name:RE | import:RE | calls:RE | string:RE | const:HEX | addr:0x..,0x..",
    )
    p.add_argument(
        "--op",
        default="decompile",
        choices=["decompile", "strings", "imports", "calls", "consts"],
        help="what to collect per function",
    )
    p.add_argument("-g", "--grep", help="regex: keep only matching lines/entries")
    p.add_argument("-n", "--limit", type=_int_arg, default=200, help="max functions")
    p.add_argument("--hits", type=_int_arg, default=5, help="max hits per function")
    p.set_defaults(
        func=lambda a: _call(
            a,
            "map",
            {
                "binary": a.binary,
                "from": a.from_,
                "op": a.op,
                "grep": a.grep,
                "limit": a.limit,
                "hits": a.hits,
            },
        )
    )

    p = sub.add_parser("notes", parents=[common], help="list recorded findings")
    p.add_argument("binary", nargs="?", help="one program, or every program when omitted")
    p.add_argument("--tag")
    p.add_argument("--at")
    p.add_argument("-q", "--query")
    p.add_argument("-n", "--limit", type=_int_arg, default=200)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "notes",
            {"binary": a.binary, "tag": a.tag, "at": a.at, "query": a.query, "limit": a.limit},
        )
    )

    p = sub.add_parser("overview", parents=[common], help="one line per program in the project")
    p.set_defaults(func=lambda a: _call(a, "overview", {}))

    p = sub.add_parser(
        "job",
        parents=[common],
        help="run a long command in the background and return at once",
    )
    p.add_argument("run", nargs="?", help="command to run, e.g. decompile or scan")
    p.add_argument("binary", nargs="?", help="program name")
    p.add_argument("-a", "--args", default="", help="extra params as key=value; pairs split on ';'")
    p.add_argument("--list", action="store_true", help="list the jobs this daemon kept")
    p.add_argument("--id", default=None, help="show one job's result")
    p.add_argument(
        "--wait", action="store_true", help="block until it finishes (same as running it)"
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "job",
            {
                "run": a.run,
                "binary": a.binary,
                "args": a.args,
                "list": a.list,
                "id": a.id,
                "wait": a.wait,
            },
        ),
    )

    p = sub.add_parser("cancel", parents=[common], help="stop a running or queued job")
    p.add_argument("id", nargs="?", help="job id (see `ghlab job --list`)")
    p.add_argument("--all", action="store_true", help="stop everything queued or running")
    p.set_defaults(func=lambda a: _call(a, "cancel", {"id": a.id, "all": a.all}))

    p = sub.add_parser("audit", parents=[common], help="re-check every stored claim")
    p.add_argument("binary", nargs="?", help="limit the audit to one program")
    p.set_defaults(func=lambda a: _call(a, "audit", {"binary": a.binary}))

    p = sub.add_parser("journal", parents=[common], help="what has been changed, and when")
    p.add_argument("--binary")
    p.add_argument("--op", help="only this operation (rename, patch, note, ...)")
    p.add_argument("--since", help="ISO date prefix, e.g. 2026-11-08")
    p.add_argument("-n", "--limit", type=_int_arg, default=50)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "journal",
            {"binary": a.binary, "op": a.op, "since": a.since, "limit": a.limit},
        )
    )

    p = sub.add_parser("report", parents=[common], help="markdown report (digest + findings)")
    p.add_argument("binary")
    p.add_argument("--top", type=_int_arg, default=6, help="call-graph hubs to include")
    p.set_defaults(func=lambda a: _call(a, "report", {"binary": a.binary, "top": a.top}))

    p = sub.add_parser("types", parents=[common], help="bulk-apply a signature/type map file")
    p.add_argument("binary")
    p.add_argument(
        "--from", dest="from_", required=True, help="map file (.json or `target = decl` text)"
    )
    p.add_argument("--dry-run", action="store_true", help="parse and list, apply nothing")
    p.set_defaults(
        func=lambda a: _call(
            a, "types", {"binary": a.binary, "from": a.from_, "dry_run": a.dry_run}
        )
    )

    p = sub.add_parser("pdb", parents=[common], help="apply a matching PDB (symbols + types)")
    p.add_argument("binary")
    p.add_argument("--file", required=True, help="path to the .pdb that matches this build")
    p.add_argument("--no-untrusted", dest="untrusted", action="store_false")
    p.set_defaults(
        func=lambda a: _call(
            a, "pdb", {"binary": a.binary, "file": a.file, "untrusted": a.untrusted}
        )
    )

    p = sub.add_parser(
        "cross-xref",
        parents=[common],
        aliases=["cross_xref"],
        help="search a string/import across all programs",
    )
    p.add_argument("query", help="regex over string data")
    p.add_argument("--binary", help="restrict to one program")
    p.add_argument("-n", "--limit", type=_int_arg, default=20)
    p.set_defaults(
        func=lambda a: _call(
            a, "cross_xref", {"query": a.query, "binary": a.binary, "limit": a.limit}
        )
    )

    p = sub.add_parser("slice", parents=[common], help="shortest call path that reaches an import")
    p.add_argument("binary")
    p.add_argument("to", help="import or function name (regex)")
    p.add_argument(
        "--from", help="stop at a caller matching this (default entry/main/WinMain/DllMain)"
    )
    p.add_argument("-d", "--depth", type=_int_arg, default=12)
    p.add_argument("-n", "--limit", type=_int_arg, default=4)
    p.add_argument("--code", action="store_true", help="include the caller's decompiled body")
    p.add_argument(
        "--forward",
        action="store_true",
        help="reverse the question: what can `to` reach (imports, with paths)",
    )
    p.set_defaults(
        func=lambda a: _call(
            a,
            "slice",
            {
                "binary": a.binary,
                "to": a.to,
                "from": getattr(a, "from"),
                "depth": a.depth,
                "limit": a.limit,
                "code": a.code or None,
                "direction": "forward" if a.forward else None,
            },
        )
    )

    p = sub.add_parser("similar", parents=[common], help="find the same logic in other programs")
    p.add_argument("binary")
    p.add_argument("target")
    p.add_argument("--against", help="compare against one program instead of all others")
    p.add_argument("-n", "--limit", type=_int_arg, default=10)
    p.add_argument("--min-score", type=float, default=0.4)
    p.set_defaults(
        func=lambda a: _call(
            a,
            "similar",
            {
                "binary": a.binary,
                "target": a.target,
                "against": a.against,
                "limit": a.limit,
                "min_score": a.min_score,
            },
        )
    )
    p = sub.add_parser("run", parents=[common], help="replay a script of ghlab commands")
    p.add_argument("path", help=".gh script: one command per line, $VAR from --set, `>` redirects")
    p.add_argument("--set", action="append", default=[], metavar="K=V", help="variable for $K")
    p.add_argument("--keep-going", action="store_true", help="continue after a failing step")
    p.add_argument("--dry-run", action="store_true", help="parse and print the plan only")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("mcp", parents=[common], help="serve MCP over stdio (for agent clients)")
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser(
        "campaign", parents=[common], help="cluster programs by shared imports/strings"
    )
    p.add_argument("--binary", help="restrict the cluster set to one program")
    p.add_argument("--min-score", type=float, default=0.35)
    p.add_argument("-n", "--limit", type=_int_arg, default=0, help="max clusters to show")
    p.set_defaults(
        func=lambda a: _call(
            a, "campaign", {"binary": a.binary, "min_score": a.min_score, "limit": a.limit}
        )
    )

    p = sub.add_parser(
        "family", parents=[common], help="report on one family: profiles, evidence, notes"
    )
    p.add_argument("binary", nargs="?", help="report the family this program belongs to")
    p.add_argument("--min-score", type=float, default=0.35)
    p.add_argument("-n", "--limit", type=_int_arg, default=0, help="max families to show")
    p.set_defaults(
        func=lambda a: _call(
            a, "family", {"binary": a.binary, "min_score": a.min_score, "limit": a.limit}
        )
    )

    helps = {action.dest: (action.help or "") for action in getattr(sub, "_choices_actions", [])}
    ap.epilog = _grouped_help(helps)
    ap.command_help = helps  # the grouped listing is built from this; tests read it too
    # The grouped epilog is the listing now.  Drop the flat one argparse would print
    # above it: it repeats every line, in registration order, with no grouping.
    getattr(sub, "_choices_actions", []).clear()
    return ap


def cmd_use(args) -> int:
    if not args.binary:
        print(read_focus() or "ghlab: no focus binary set")
        return 0
    if args.binary == "-":
        print("ghlab: `use -` makes no sense", file=sys.stderr)
        return 2
    write_focus(args.binary)
    print(f"focus = {args.binary}  (pass '-' as the binary to reuse it)")
    return 0


def _call(args, cmd: str, params: dict[str, Any] | None = None) -> int:
    params = {k: v for k, v in (params or {}).items() if v is not None}
    if params.get("binary") == "-":
        focus = read_focus()
        if not focus:
            print("ghlab: no focus binary; run `ghlab use <binary>` first", file=sys.stderr)
            return 2
        params["binary"] = focus
    client = Client(args.url, timeout=getattr(args, "timeout", None))
    try:
        result = client.call(cmd, **params)
    except RemoteError as ex:
        debug = bool(os.environ.get("GHLAB_DEBUG"))
        print(f"ghlab: {str(ex) if debug else _friendly(str(ex))}", file=sys.stderr)
        shape = _shape_hint(cmd, str(ex))
        if shape:
            print(shape, file=sys.stderr)
        if ex.trace and debug:
            print(ex.trace, file=sys.stderr)
        return 1
    if getattr(args, "json", False) or cmd not in FORMATTERS:
        _print_json(result)
    else:
        print(FORMATTERS[cmd](result))
    return 0


def cmd_run(a: argparse.Namespace) -> int:
    from . import pipeline

    variables: dict[str, str] = {}
    for item in a.set or []:
        if "=" not in item:
            print(f"ghlab: --set takes K=V, got {item!r}", file=sys.stderr)
            return 2
        key, value = item.split("=", 1)
        variables[key.strip()] = value
    try:
        summary = pipeline.run_file(a.path, variables, keep_going=a.keep_going, dry_run=a.dry_run)
    except pipeline.PipelineError as ex:
        print(f"ghlab: {ex}", file=sys.stderr)
        return 2
    except OSError as ex:
        print(f"ghlab: {ex}", file=sys.stderr)
        return 2
    if a.json:
        _print_json(summary)
    elif summary["dry_run"]:
        print(f"{summary['total']} step(s) planned (dry run)")
    else:
        spent = sum(int(s.get("ms") or 0) for s in summary["steps"])
        ok = summary["ran"] - summary["failed"]
        print(f"{ok}/{summary['total']} steps ok in {spent}ms")
        for s in summary["steps"]:
            if s.get("written"):
                print(f"  line {s['line']} -> {s['written']}")
        for s in summary["steps"]:
            if s["status"] == "failed":
                print(f"  line {s['line']}: {s['command']} - {s['error']}")
    return 1 if summary["failed"] else 0


def cmd_mcp(_args: argparse.Namespace) -> int:
    from . import mcp

    return mcp.serve()


def main(argv: list[str] | None = None) -> int:
    # Piped output is UTF-8 (agents, editors); a real console keeps its codepage.
    if not sys.stdout.isatty():
        with contextlib.suppress(Exception):  # a StringIO in tests has no reconfigure
            sys.stdout.reconfigure(encoding="utf-8")  # ty: ignore[unresolved-attribute]
    argv = list(sys.argv[1:] if argv is None else argv)
    # `--json` is accepted before or after the subcommand.
    global_json = "--json" in argv
    if global_json:
        argv = [a for a in argv if a != "--json"]
    parser = build_parser()
    args = parser.parse_args(argv)
    if global_json:
        args.json = True
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
