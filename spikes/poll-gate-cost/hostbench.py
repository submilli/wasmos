#!/usr/bin/env python3
"""Host side of the poll/gate cost experiment.

Runs each (variant, workload) as its own `wasmos run` under `/usr/bin/time -l` and records retired
instructions, cycles and wall time for the whole OS process. Instructions are stable under host load;
cycles and wall time are reported as the best of N runs. Every run has a 180 s timeout.

usage: POLLS_WORK=<dir> WASMOS_HOME=<store> hostbench.py busybox|python REPS OUT.json VARIANT...
"""
import json
import os
import re
import subprocess
import sys

# POLLS_WORK   the scratch directory build.sh wrote to (its out/ is mounted at /x in the guest)
# WASMOS_HOME  an image store holding wasmos-base and wasmos-python
W = os.environ["POLLS_WORK"]
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLI = f"{REPO}/target/release/wasmos"
ENV = dict(os.environ)

kind, reps, outp = sys.argv[1], int(sys.argv[2]), sys.argv[3]
variants = sys.argv[4:]

# busybox input data is generated inside the guest with the image's own busybox:
# reading a large file through a bind mount is pathologically slow (vfs.rs read_at, HostBind).
GEN = {
    "none": "true",
    "n": "seq 1 4000000 > /tmp/n",
    "big": "seq 1 4000000 > /tmp/n; cat /tmp/n /tmp/n /tmp/n > /tmp/big",
    "r": "seq 1 700000 | awk '{print ($1*7919)%1000003, \"k\" ($1*104729)%999983}' > /tmp/r",
}
B5 = "/tmp/big /tmp/big /tmp/big /tmp/big /tmp/big"
# workload -> (data kind, applet command line); "startup-K" is the same wrapper with no workload
BB = {
    "startup-none": ("none", "true"),
    "startup-n": ("n", "true"),
    "startup-big": ("big", "true"),
    "startup-r": ("r", "true"),
    "sha256": ("big", "sha256sum " + B5),
    "gzip": ("n", "gzip -c /tmp/n"),
    "sort": ("r", "sort /tmp/r"),
    "sortn": ("r", "sort -n /tmp/r"),
    "awk": ("none", "awk 'BEGIN{for(i=0;i<1500000;i++){s+=i%7; t=t+length(i)}; print s,t}'"),
    "sh": ("none", "sh -c 'i=0; while [ $i -lt 1200000 ]; do i=$((i+1)); done'"),
    "grep": ("n", "grep -c '[0-9]*7[0-9]*31$' /tmp/n"),
    "sed": ("n", "sed 's/1\\(.\\)2/2\\11/g' /tmp/n"),
    "wc": ("big", "wc " + B5),
}
PY = ["startup", "loops", "objects", "containers", "strings", "json", "regex"]


def baseline(w):
    return "startup-" + BB[w][0] if kind == "busybox" else "startup"


def command(variant, work):
    common = [CLI, "run", "--rm", "--network", "none", "-m", "2g", "-v", f"{W}/out:/x"]
    if kind == "busybox":
        data, applet = BB[work]
        return common + ["wasmos-base", "/bin/sh", "-c", f"{GEN[data]}; exec /x/{variant}/busybox {applet}"]
    return common + ["-e", "PYTHONHOME=/usr", "wasmos-python", f"/x/{variant}/python3.13", "/x/bench.py", work]


def measure(cmd):
    try:
        p = subprocess.run(
            ["/usr/bin/time", "-l"] + cmd, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=180
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["pkill", "-f", f"{CLI} run"])
        sys.exit(f"run exceeded 180 s and was killed: {' '.join(cmd)}")
    err = p.stderr
    ins = re.search(r"(\d+)\s+instructions retired", err)
    cyc = re.search(r"(\d+)\s+cycles elapsed", err)
    real = re.search(r"([\d.]+) real", err)
    if p.returncode != 0 or not ins:
        sys.exit(f"run failed ({p.returncode}): {' '.join(cmd)}\n{err[-800:]}")
    return int(ins.group(1)), int(cyc.group(1)), float(real.group(1))


works = list(BB) if kind == "busybox" else PY
real_works = [w for w in works if not w.startswith("startup")]
res = {}
for v in variants:  # warm the compilation cache
    measure(command(v, works[0]))
for r in range(reps):
    for w in works:
        for v in variants:
            i, c, t = measure(command(v, w))
            e = res.setdefault(v, {}).setdefault(w, {"ins": [], "cyc": [], "real": []})
            e["ins"].append(i)
            e["cyc"].append(c)
            e["real"].append(t)
    print(f"rep {r + 1}/{reps} done", flush=True)
    json.dump(res, open(outp, "w"))

base = variants[0]


def table(key, unit, scale):
    print(f"\n{key} ({unit}), baseline subtracted, best of {reps}; overhead relative to {base}")
    print(f"{'workload':11}" + "".join(f"{v:>20}" for v in variants))
    tot = {v: 0.0 for v in variants}
    for w in real_works:
        row = f"{w:11}"
        b = min(res[base][w][key]) - min(res[base][baseline(w)][key])
        for v in variants:
            x = min(res[v][w][key]) - min(res[v][baseline(w)][key])
            tot[v] += x
            row += f"{x / scale:10.2f} {((x / b) - 1) * 100:+7.1f}%"
        print(row)
    print(f"{'total':11}" + "".join(f"{tot[v] / scale:10.2f} {((tot[v] / tot[base]) - 1) * 100:+7.1f}%" for v in variants))


table("ins", "billions of instructions", 1e9)
table("cyc", "billions of cycles", 1e9)
table("real", "seconds", 1.0)
noise = max((max(res[base][w]["ins"]) - min(res[base][w]["ins"])) / min(res[base][w]["ins"]) for w in real_works)
print(f"\nlargest run-to-run variation in instructions for {base}: {noise * 100:.2f}%")
