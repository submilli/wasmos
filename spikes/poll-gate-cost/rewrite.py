#!/usr/bin/env python3
"""Experiment only: add ABI-v2-style loop polls and indirect-call gates to a module's text form.

usage: rewrite.py IN.wat OUT.wat [--poll import|tls|const:ADDR|addimport] [--gate]

  --poll import     read the kernel block through the module's existing submilli.__kernel_block import
  --poll addimport  add that import (the module must have no imported globals) and use it
  --poll tls        read it as __tls_base + exported __submilli_kernel_block offset (v1 static layout)
  --poll const:A    read signal_pending from the fixed address A+4
  --gate            route every call_indirect through a per-signature gate that compares with DYN_BASE
"""
import re
import sys

DYN_BASE = 0x0100_0000

src, dst = sys.argv[1], sys.argv[2]
poll = None
gate = False
rpath = None
args = sys.argv[3:]
while args:
    a = args.pop(0)
    if a == "--poll":
        poll = args.pop(0)
    elif a == "--gate":
        gate = True
    elif a == "--rpath":
        rpath = args.pop(0)
    else:
        sys.exit(f"unknown argument {a}")

lines = open(src).read().split("\n")
if rpath:
    for i, l in enumerate(lines[:200]):
        if l.strip().startswith("(runtime-path "):
            lines[i] = f'    (runtime-path "{rpath}")'

type_re = re.compile(r"^\s*\(type \(;(\d+);\) \(func(?: \(param ([^)]*)\))?(?: \(result ([^)]*)\))?\)\)$")
types = {}
last_type_line = -1
for i, l in enumerate(lines):
    if l.startswith("  (type "):
        m = type_re.match(l)
        if not m:
            sys.exit(f"unparsed type line: {l}")
        types[int(m.group(1))] = (tuple((m.group(2) or "").split()), tuple((m.group(3) or "").split()))
        last_type_line = i
    elif l.startswith("  (import ") or l.startswith("  (func "):
        break
ntypes = len(types)
new_types = []


def type_index(params, results):
    for k, v in types.items():
        if v == (tuple(params), tuple(results)):
            return k
    k = ntypes + len(new_types)
    types[k] = (tuple(params), tuple(results))
    p = f" (param {' '.join(params)})" if params else ""
    r = f" (result {' '.join(results)})" if results else ""
    new_types.append(f"  (type (;{k};) (func{p}{r}))")
    return k


# function index space
nfuncs = 0
last_func_line = -1
for i, l in enumerate(lines):
    if l.startswith("  (import ") and "(func (;" in l:
        nfuncs += 1
    elif l.startswith("  (func (;"):
        nfuncs += 1
        last_func_line = i
insert_funcs_at = next(i for i in range(last_func_line + 1, len(lines)) if lines[i].startswith("  ("))
new_funcs = []


def add_func(text_lines):
    idx = nfuncs + len(new_funcs)
    new_funcs.append((idx, text_lines))
    return idx


stats = {"polls": 0, "gated": 0, "ungated": 0, "gates": 0}

# ---- polls
if poll:
    if poll == "addimport":
        if any(l.startswith("  (import ") and "(global (;" in l for l in lines):
            sys.exit("addimport: module already imports globals")
        mem_line = next(i for i, l in enumerate(lines) if l.startswith('  (import "submilli" "memory"'))
        g = re.compile(r"\bglobal\.(get|set) (\d+)")
        e = re.compile(r"\(global (\d+)\)")
        for i, l in enumerate(lines):
            if "global" in l:
                l = g.sub(lambda m: f"global.{m.group(1)} {int(m.group(2)) + 1}", l)
                l = e.sub(lambda m: f"(global {int(m.group(1)) + 1})", l)
                lines[i] = l
        lines.insert(mem_line + 1, '  (import "submilli" "__kernel_block" (global (;0;) (mut i64)))')
        if last_type_line > mem_line:
            last_type_line += 1
        insert_funcs_at += 1
        load = ["global.get 0", "i32.load offset=4"]
    elif poll == "import":
        m = None
        for l in lines:
            m = re.match(r'^\s*\(import "submilli" "__kernel_block" \(global \(;(\d+);\) \(mut i64\)\)\)$', l)
            if m:
                break
        if not m:
            sys.exit("no submilli.__kernel_block import")
        load = [f"global.get {m.group(1)}", "i32.load offset=4"]
    elif poll == "tls":
        exp = {}
        for l in lines:
            m = re.match(r'^\s*\(export "([^"]+)" \(global (\d+)\)\)$', l)
            if m:
                exp[m.group(1)] = int(m.group(2))
        off_global = exp["__submilli_kernel_block"]
        off = None
        for l in lines:
            m = re.match(rf"^\s*\(global \(;{off_global};\) i64 i64\.const (\d+)\)$", l)
            if m:
                off = int(m.group(1))
        if off is None:
            sys.exit("kernel-block offset global not found")
        load = [f"global.get {exp['__tls_base']}", f"i32.load offset={off + 4}"]
    elif poll == "gimp":
        # the flag itself is an imported mutable i32 global: no memory access at all
        imp = [i for i, l in enumerate(lines) if l.startswith("  (import ")]
        k = sum(1 for i in imp if "(global (;" in lines[i])
        g = re.compile(r"\bglobal\.(get|set) (\d+)")
        e = re.compile(r"\(global (\d+)\)")
        bump = lambda n: n + 1 if n >= k else n
        for i, l in enumerate(lines):
            if "global" in l:
                l = g.sub(lambda m: f"global.{m.group(1)} {bump(int(m.group(2)))}", l)
                l = e.sub(lambda m: f"(global {bump(int(m.group(1)))})", l)
                lines[i] = l
        lines.insert(imp[-1] + 1, f'  (import "submilli" "__signal_pending" (global (;{k};) (mut i32)))')
        load = [f"global.get {k}"]
    elif poll == "gdef":
        # the flag is a mutable i32 global the module defines (the kernel would set it through an export)
        nglob = sum(1 for l in lines if (l.startswith("  (import ") and "(global (;" in l) or l.startswith("  (global (;"))
        defs = [i for i, l in enumerate(lines) if l.startswith("  (global (;")]
        at = defs[-1] if defs else max(i for i, l in enumerate(lines) if l.startswith("  (import "))
        lines.insert(at + 1, f"  (global (;{nglob};) (mut i32) i32.const 0)")
        load = [f"global.get {nglob}"]
    elif poll.startswith("const:"):
        addr = int(poll.split(":", 1)[1], 0)
        load = [f"i64.const {addr}", "i32.load offset=4"]
    else:
        sys.exit(f"unknown poll mode {poll}")

    stub = add_func(["(type {T})", "nop"])
    out = []
    for l in lines:
        out.append(l)
        s = l.lstrip()
        if s == "loop" or s.startswith("loop "):
            ind = l[: len(l) - len(s)] + "  "
            out.extend([ind + x for x in load] + [ind + "if", ind + f"  call {stub}", ind + "end"])
            stats["polls"] += 1
    # positions shift: recompute insertion points
    lines = out
    last_func_line = max(i for i, l in enumerate(lines) if l.startswith("  (func (;"))
    insert_funcs_at = next(i for i in range(last_func_line + 1, len(lines)) if lines[i].startswith("  ("))
    last_type_line = -1
    for i, l in enumerate(lines):
        if l.startswith("  (type "):
            last_type_line = i
        elif l.startswith("  (import ") or l.startswith("  (func "):
            break

# ---- gates
if gate:
    ci = re.compile(r"^(\s*)(return_)?call_indirect (?:0 )?\(type (\d+)\)\s*$")
    gates = {}
    for i, l in enumerate(lines):
        m = ci.match(l)
        if not m:
            continue
        t = int(m.group(3))
        params, results = types[t]
        if len(results) > 1:
            stats["ungated"] += 1
            continue
        if t not in gates:
            gt = type_index(list(params) + ["i64"], list(results))
            n = len(params)
            body = [f"(type {gt})", f"local.get {n}", f"i64.const {DYN_BASE}", "i64.lt_u"]
            body.append(f"if (result {results[0]})" if results else "if")
            body += [f"  local.get {k}" for k in range(n + 1)]
            body += [f"  call_indirect (type {t})", "else", "  unreachable", "end"]
            gates[t] = add_func(body)
            stats["gates"] += 1
        lines[i] = f"{m.group(1)}{'return_call' if m.group(2) else 'call'} {gates[t]}"
        stats["gated"] += 1

# ---- emit new functions and types
empty_t = type_index([], [])
func_text = []
for idx, body in new_funcs:
    head = body[0].replace("{T}", str(empty_t))
    func_text.append(f"  (func (;{idx};) {head}")
    func_text.extend("    " + b for b in body[1:])
    func_text[-1] += ")"
lines[insert_funcs_at:insert_funcs_at] = func_text
if new_types:
    lines[last_type_line + 1 : last_type_line + 1] = new_types

open(dst, "w").write("\n".join(lines))
print(f"{dst.rsplit('/', 1)[-1]}: {stats}")
