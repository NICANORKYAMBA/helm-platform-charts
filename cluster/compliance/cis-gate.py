#!/usr/bin/env python3
"""Fail unless every kube-bench FAIL has a current, accepted exception.

    cis-gate.py REPORT_DIR cis-exceptions.yaml

REPORT_DIR holds one kube-bench JSON file per node (run-kube-bench.sh writes
them). Prints the problems and exits 1 if there is any:
  - a FAIL that is not in the register;
  - an exception past its review date;
  - an exception that no longer FAILs (stale).
See docs/20 section 2.4.
"""
import datetime
import json
import pathlib
import sys

import yaml


def main() -> int:
    report = pathlib.Path(sys.argv[1])
    register = yaml.safe_load(open(sys.argv[2]))["exceptions"]
    today = datetime.date.today()

    fails = set()
    for f in sorted(report.glob("*.json")):
        node = f.stem
        for control in json.loads(f.read_text())["Controls"]:
            for test in control["tests"]:
                for r in test["results"]:
                    if r["status"] == "FAIL":
                        fails.add((node, r["test_number"], r["test_desc"]))
    if not fails and not list(report.glob("*.json")):
        print(f"no kube-bench results in {report}")
        return 1

    accepted = {(n, e["id"]): e for e in register for n in e["nodes"]}
    problems = []
    for node, tid, desc in sorted(fails):
        e = accepted.get((node, tid))
        if e is None:
            problems.append(f"unaccepted FAIL {tid} on {node}: {desc}")
        elif datetime.date.fromisoformat(str(e["review"])) < today:
            problems.append(f"exception {tid} on {node} expired on {e['review']}: review it")
    failing = {(n, t) for n, t, _ in fails}
    for key in sorted(accepted):
        if key not in failing:
            problems.append(f"stale exception {key[1]} on {key[0]}: it passes now, remove it")

    for p in problems:
        print(p)
    if not problems:
        print(f"{len(fails)} FAIL(s), all accepted in the register")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
