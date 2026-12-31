#!/usr/bin/env python3
"""Every scanner suppression in the repository must say why, and when it is looked at again.

    scripts/check-suppressions.py [repository root]   (default: the current directory)

A suppression without a reason can't be reviewed, and one without a review date is never
reviewed: it stays long after the reason for it is gone. This script fails (exit 1) on:

  .checkov.yaml        a skip-check entry without a "reason:" and a "review: YYYY-MM-DD" comment
                       above it, or with a review date in the past
  appsec/zap-rules.tsv an IGNORE rule without a reason and a review date, or past its date
  any tracked file     an inline suppression with no reason after it:
                         checkov:skip=ID: reason       checkov.io/skipN: ID=reason
                         nosemgrep: rule-id  -- reason   gitleaks:allow -- reason
docs/21-application-security.md, section 6.
"""
import datetime
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
today = datetime.date.today()
problems = []
REVIEW = re.compile(r"review:\s*(\d{4}-\d{2}-\d{2})")


def check_date(where, text):
    m = REVIEW.search(text)
    if not m:
        problems.append(f"{where}: no review date (review: YYYY-MM-DD)")
        return
    if datetime.date.fromisoformat(m.group(1)) < today:
        problems.append(f"{where}: review date {m.group(1)} has passed: review it, then renew or remove it")


# 1. .checkov.yaml: the comment block above each skip-check entry
ck = root / ".checkov.yaml"
if ck.exists():
    lines = ck.read_text().splitlines()
    in_skips = False
    comment = []
    count = 0
    for n, line in enumerate(lines, 1):
        if re.match(r"^skip-check:\s*$", line):
            in_skips, comment = True, []
            continue
        if in_skips and line and not line.startswith(" "):
            in_skips = False
        if not in_skips:
            continue
        s = line.strip()
        if s.startswith("#"):
            comment.append(s)
        elif s.startswith("- "):
            count += 1
            block = " ".join(comment)
            where = f".checkov.yaml:{n} skip {s[2:].strip()}"
            if "reason:" not in block:
                problems.append(f"{where}: no reason")
            check_date(where, block)
            comment = []
    print(f".checkov.yaml: {count} skipped checks")

# 2. appsec/zap-rules.tsv: IGNORE rules
zr = root / "appsec" / "zap-rules.tsv"
if zr.exists():
    count = 0
    for n, line in enumerate(zr.read_text().splitlines(), 1):
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1] == "IGNORE":
            count += 1
            where = f"appsec/zap-rules.tsv:{n} rule {parts[0]}"
            reason = parts[2] if len(parts) > 2 else ""
            if len(REVIEW.sub("", reason).strip(" ().")) < 10:
                problems.append(f"{where}: no reason")
            check_date(where, reason)
    print(f"appsec/zap-rules.tsv: {count} ignored rules")

# 3. inline suppressions in tracked files
INLINE = [
    (re.compile(r"checkov:skip=([A-Z0-9_]+)(.*)"), lambda rest: re.sub(r"^:\s*", "", rest)),
    (re.compile(r"checkov\.io/skip\d+:\s*([A-Z0-9_]+)(.*)"), lambda rest: re.sub(r"^=\s*", "", rest)),
    (re.compile(r"nosemgrep(?::\s*[\w.\-]+)?(.*)"), lambda rest: re.sub(r"^\s*--\s*", "", rest) if "--" in rest else ""),
    (re.compile(r"gitleaks:allow(.*)"), lambda rest: re.sub(r"^\s*--\s*", "", rest) if "--" in rest else ""),
]
try:
    files = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard"],
                           capture_output=True, text=True, check=True).stdout.split("\n")
except (subprocess.CalledProcessError, FileNotFoundError):
    files = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()]
skip_self = {"scripts/check-suppressions.py", "tests/appsec-tests.sh"}
count = 0
for f in files:
    if not f or f in skip_self or f.startswith("docs/"):
        continue
    p = root / f
    try:
        text = p.read_text()
    except (UnicodeDecodeError, OSError):
        continue
    for n, line in enumerate(text.splitlines(), 1):
        for rx, reason_of in INLINE:
            m = rx.search(line)
            if m:
                count += 1
                reason = reason_of(m.groups()[-1]).strip()
                if len(reason) < 10:
                    problems.append(f"{f}:{n}: inline suppression without a reason: {line.strip()[:80]}")
print(f"inline suppressions: {count}")

for p in problems:
    print(f"FAIL {p}")
if problems:
    sys.exit(1)
print("every suppression has a reason and a review date that has not passed")
