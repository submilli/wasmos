"""Python workloads of the signal-poll benchmark (`tests/bench/signal_poll.py`), run in the guest.

The same six as the first measurement of M0-20 (`spikes/poll-gate-cost/bench.py`), so the numbers
compare. Prints one line per workload: name milliseconds.
"""
import json
import re
import sys
import time


def loops(n):
    # pure interpreter work: arithmetic, branches, a function call per iteration
    def f(a, b):
        return (a * 31 + b) % 1000003

    s = 0
    for i in range(n):
        s = f(s, i)
        if i & 1:
            s ^= i
    return s


class P:
    __slots__ = ("x", "y")

    def __init__(self, x, y):
        self.x = x
        self.y = y

    def norm(self):
        return self.x * self.x + self.y * self.y


def objects(n):
    # attribute access, method calls, allocation
    t = 0
    for i in range(n):
        p = P(i, i + 1)
        t += p.norm() & 7
    return t


def containers(n):
    # dict and list operations, comprehension, sort with a key function
    d = {}
    for i in range(n):
        d[(i * 7919) % 100003] = i
    l = [v * 2 for v in d.values()]
    l.sort(key=lambda v: -v)
    return len(l) + sum(l[:10])


def strings(n):
    parts = []
    for i in range(n):
        parts.append(str(i))
    s = ",".join(parts)
    return len(s.split(",")) + s.count("7") + len(s.upper())


def jsonwork(n):
    obj = [{"id": i, "name": "item%d" % i, "tags": ["a", "b", i], "v": i / 3} for i in range(n)]
    for _ in range(4):
        s = json.dumps(obj)
        obj = json.loads(s)
    return len(s)


def regex(n):
    text = " ".join("user%d@example%d.com x%dy" % (i, i % 13, i) for i in range(n))
    pat = re.compile(r"[a-z]+(\d+)@example(\d+)\.com")
    return sum(int(m.group(2)) for m in pat.finditer(text))


WORK = [
    ("loops", loops, 1_500_000),
    ("objects", objects, 700_000),
    ("containers", containers, 400_000),
    ("strings", strings, 600_000),
    ("json", jsonwork, 30_000),
    ("regex", regex, 120_000),
]

# usage: bench.py WORKLOAD   (one workload per process, so the host can count its instructions)
#        bench.py startup    (does nothing: measures interpreter start-up)
which = sys.argv[1] if len(sys.argv) > 1 else "all"
for name, fn, n in WORK:
    if which not in ("all", name):
        continue
    t0 = time.perf_counter()
    fn(n)
    print(name, round((time.perf_counter() - t0) * 1000, 1), flush=True)
