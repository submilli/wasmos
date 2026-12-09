#!/usr/bin/env python3
"""Run one CPython 3.13 multiprocessing / shared_memory test target under WasmOS (plan issue M6-08).

Tests listed under `skip` in `manifest.json` next to this script are skipped with their
recorded reason. Any entry in `skip` matching this target that does not match an actual test
is an error, so the skip list cannot go stale silently.
"""

import json
import pathlib
import sys
import unittest


def each_test(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from each_test(item)
        else:
            yield item


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: run.py <dotted test module or TestCase>", file=sys.stderr)
        return 2
    target = sys.argv[1]
    manifest_path = pathlib.Path(__file__).parent / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    prefix = f"{target}."
    skip = {
        tid: why
        for tid, why in manifest.get("skip", {}).items()
        if tid == target or tid.startswith(prefix)
    }

    try:
        suite = unittest.defaultTestLoader.loadTestsFromName(target)
    except unittest.SkipTest as reason:
        print(f"{target}: skipped: {reason}")
        return 0

    count = 0
    for test in each_test(suite):
        count += 1
        why = skip.pop(test.id(), None)
        if why is not None:
            method = getattr(test, test._testMethodName)
            setattr(test, test._testMethodName, unittest.skip(why)(method))

    if count == 0:
        print(f"{target}: discovered 0 tests", file=sys.stderr)
        return 2
    if skip:
        print(
            f"{target}: manifest.json skips tests that do not exist: {sorted(skip)}",
            file=sys.stderr,
        )
        return 2

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
