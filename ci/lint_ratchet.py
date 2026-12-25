#!/usr/bin/env python3
"""shellcheck and actionlint findings may fall but never rise, per file and code.

The findings a repository has are recorded in `ci/lint_baseline.json` (a lot of
them in generated completions, or PowerShell steps that actionlint reads as
bash). The ratchet fails on any finding a change adds: a (file, code) pair
whose count rose, or one that is not in the baseline. A count that fell fails
too, with the command that lowers the baseline (`update`): the baseline equals
the counts, so a fixed finding never becomes room for a new one.

Usage:
  ci/lint_ratchet.py check  [--baseline B] [--only shellcheck|actionlint]
  ci/lint_ratchet.py update [--baseline B]
  ci/lint_ratchet.py list   [--only ...]      # every finding, no verdict

Run from the repository root. The script runs the linters itself:

  shellcheck  `shellcheck -f json1 -S warning` (errors and warnings; info and
              style are left out) on the tracked files
              that end in .sh or .bash, and the tracked files without an
              extension whose shebang names sh, bash, dash or ksh (the last
              path component, or the program `env` runs, `env -S` included).
              zsh scripts are skipped (shellcheck cannot read them).
  actionlint  `actionlint -format '{{json .}}' -pyflakes=` on the repository's
              workflows, with `.github/actionlint.yaml` (self-hosted runner
              labels) when present. actionlint runs shellcheck on `run:`
              blocks at the same severity (SHELLCHECK_OPTS). A shellcheck
              finding inside a workflow is keyed `shellcheck:SC<code>`, any
              other by actionlint's kind (`expression`, `runner-label`, ...).

The counts depend on the linter versions: CI installs the versions the
baseline names (SHELLCHECK_VERSION / ACTIONLINT_VERSION in the workflow), and
a run with other versions prints a note. A workflow or script that is renamed
keeps its findings under the old name in the baseline: run `update` in the
change that renames it.

Exit 0 the counts equal the baseline, 1 a finding was added or a count fell
below the baseline, 2 a linter is missing or failed, or the baseline is
unreadable.

Python 3 standard library only. Every repository that runs it holds this same
file, byte for byte, with its own ci/lint_baseline.json.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

FORMAT = 1
DEFAULT_BASELINE = os.path.join("ci", "lint_baseline.json")
SEVERITY = "warning"
TOOLS = ("shellcheck", "actionlint")
SHELL_EXT = (".sh", ".bash")
SHELLS = (b"sh", b"bash", b"dash", b"ksh")
# env's options before the program (GNU and BSD): the ones that take a value.
ENV_VALUE_OPTIONS = (b"-u", b"--unset", b"-C", b"--chdir", b"-P", b"-a", b"--argv0")
SC_CODE = re.compile(r"\b(SC\d{4})\b")
MAX_LOCATIONS = 20


class LintError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #

def git_files(root="."):
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def shebang_program(head):
    """The program a `#!` line runs, by its last path component; `env`'s program
    when the interpreter is env (its options and NAME=VALUE skipped, `-S` split).
    None when the line is not a shebang or names no program."""
    if not head.startswith(b"#!"):
        return None
    words = head[2:].split()
    if not words:
        return None
    program = os.path.basename(words[0])
    if program != b"env":
        return program
    args = words[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in ENV_VALUE_OPTIONS:
            i += 2
        elif a.startswith(b"-S") and len(a) > 2:
            return os.path.basename(a[2:])  # env -Sbash: the program glued to -S
        elif a.startswith(b"-") or b"=" in a:
            i += 1
        else:
            return os.path.basename(a)
    return None


def first_line(path):
    try:
        with open(path, "rb") as fh:
            return fh.readline(200)
    except OSError:
        return b""


def shell_scripts(paths, root="."):
    """The tracked shell scripts shellcheck can read, sorted."""
    scripts = []
    for p in paths:
        full = os.path.join(root, p)
        if not os.path.isfile(full) or os.path.islink(full):
            continue
        program = shebang_program(first_line(full))
        if program == b"zsh":
            continue
        base = os.path.basename(p)
        if p.endswith(SHELL_EXT) or ("." not in base and program in SHELLS):
            scripts.append(p)
    return sorted(scripts)


def workflow_files(root="."):
    d = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(d):
        return []
    return sorted(os.path.join(".github", "workflows", f) for f in os.listdir(d) if f.endswith((".yml", ".yaml")))


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def parse_shellcheck(text):
    """Findings of `shellcheck -f json1`: list of (file, code, line, message)."""
    data = json.loads(text or '{"comments": []}')
    comments = data.get("comments", data) if isinstance(data, dict) else data
    out = []
    for c in comments:
        out.append((c["file"], f"SC{c['code']}", c.get("line", 0), c.get("message", "")))
    return out


def parse_actionlint(text):
    """Findings of `actionlint -format '{{json .}}'`: list of (file, key, line, message)."""
    data = json.loads(text or "[]")
    out = []
    for e in data or []:
        kind = e.get("kind") or "unknown"
        key = kind
        if kind == "shellcheck":
            m = SC_CODE.search(e.get("message", ""))
            key = f"shellcheck:{m.group(1)}" if m else "shellcheck"
        path = os.path.normpath(e.get("filepath", ""))
        out.append((path, key, e.get("line", 0), e.get("message", "")))
    return out


def count(findings):
    counts = {}
    for f, key, _line, _msg in findings:
        counts.setdefault(f, {})
        counts[f][key] = counts[f].get(key, 0) + 1
    return {f: dict(sorted(v.items())) for f, v in sorted(counts.items())}


# --------------------------------------------------------------------------- #
# Running the linters
# --------------------------------------------------------------------------- #

def _env():
    env = dict(os.environ)
    env["SHELLCHECK_OPTS"] = f"--severity={SEVERITY}"
    return env


def tool_version(name):
    exe = shutil.which(name)
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(?m)^version:\s*(\S+)", out) or re.search(r"(?m)^v?(\d+\.\d+\.\d+)", out)
    return m.group(1) if m else out.strip().splitlines()[0] if out.strip() else None


def run_shellcheck(root="."):
    exe = shutil.which("shellcheck")
    if not exe:
        raise LintError("shellcheck is not installed")
    scripts = shell_scripts(git_files(root), root)
    findings = []
    # Batches keep the command line short; shellcheck exits 1 when it finds anything.
    for i in range(0, len(scripts), 200):
        batch = scripts[i:i + 200]
        p = subprocess.run([exe, "-f", "json1", "-S", SEVERITY] + batch, cwd=root,
                           capture_output=True, text=True, env=_env())
        if p.returncode not in (0, 1):
            raise LintError(f"shellcheck failed (exit {p.returncode}): {p.stderr.strip()[:500]}")
        findings.extend(parse_shellcheck(p.stdout))
    return findings, len(scripts)


def run_actionlint(root="."):
    files = workflow_files(root)
    if not files:
        return [], 0
    exe = shutil.which("actionlint")
    if not exe:
        raise LintError("actionlint is not installed")
    cmd = [exe, "-format", "{{json .}}", "-pyflakes="]
    sc = shutil.which("shellcheck")
    cmd.append(f"-shellcheck={sc or ''}")
    cfg = os.path.join(".github", "actionlint.yaml")
    if os.path.isfile(os.path.join(root, cfg)):
        cmd += ["-config-file", cfg]
    p = subprocess.run(cmd + files, cwd=root, capture_output=True, text=True, env=_env())
    if p.returncode not in (0, 1):
        raise LintError(f"actionlint failed (exit {p.returncode}): {p.stderr.strip()[:500]}")
    return parse_actionlint(p.stdout), len(files)


def run_all(only=None, root="."):
    result = {}
    for tool in TOOLS:
        if only and tool != only:
            continue
        findings, n = (run_shellcheck if tool == "shellcheck" else run_actionlint)(root)
        result[tool] = (findings, n)
    return result


# --------------------------------------------------------------------------- #
# Baseline and comparison
# --------------------------------------------------------------------------- #

def compare(baseline, current):
    """(regressions, improvements) of one tool: lists of (file, key, baseline count or None, count)."""
    regressions, improvements = [], []
    for f, keys in current.items():
        for key, n in keys.items():
            b = baseline.get(f, {}).get(key)
            if b is None or n > b:
                regressions.append((f, key, b, n))
            elif n < b:
                improvements.append((f, key, b, n))
    for f, keys in baseline.items():
        for key, b in keys.items():
            if key not in current.get(f, {}) and b > 0:
                improvements.append((f, key, b, 0))
    return sorted(regressions, key=lambda r: (r[0], r[1])), sorted(improvements, key=lambda r: (r[0], r[1]))


def load_baseline(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise LintError(f"{path}: not a lint ratchet baseline of format {FORMAT}")
    return data


def baseline_doc(counts, versions):
    doc = {
        "format": FORMAT,
        "note": "Findings per file and code (ci/lint_ratchet.py). Lower them with: python3 ci/lint_ratchet.py update",
        "severity": SEVERITY,
    }
    for tool in TOOLS:
        doc[f"{tool}_version"] = versions.get(tool) or ""
    for tool in TOOLS:
        c = counts.get(tool, {})
        doc[f"{tool}_total"] = sum(sum(v.values()) for v in c.values())
        doc[tool] = c
    return doc


def write_json(path, doc):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def cmd_check(args):
    base = load_baseline(args.baseline)
    results = run_all(args.only)
    failed = False
    lowered = False
    for tool, (findings, n) in results.items():
        version = tool_version(tool)
        want = base.get(f"{tool}_version")
        if want and version and want != version:
            print(f"lint ratchet: note: the baseline counted {tool} {want}, this is {version}; counts can differ")
        current = count(findings)
        regressions, improvements = compare(base.get(tool, {}), current)
        for f, key, b, c in regressions:
            what = "new" if b is None else f"rose from {b}"
            print(f"lint ratchet: FAIL {tool} {f} {key}: {c} finding(s), {what}")
            locs = sorted((line, msg) for ff, k, line, msg in findings if ff == f and k == key)
            for line, msg in locs[:MAX_LOCATIONS]:
                print(f"    {f}:{line}: {msg.splitlines()[0][:200]}")
        for f, key, b, c in improvements:
            print(f"lint ratchet: FAIL {tool} {f} {key} fell from {b} to {c}: lower the baseline in this change")
        failed = failed or bool(regressions)
        lowered = lowered or bool(improvements)
        total = sum(sum(v.values()) for v in current.values())
        print(f"lint ratchet: {tool}: {n} file(s), {total} finding(s) at severity {SEVERITY}+ "
              f"(baseline {base.get(f'{tool}_total', '?')}), {len(regressions)} regression(s), "
              f"{len(improvements)} count(s) below the baseline")
    if lowered:
        cmd = "python3 ci/lint_ratchet.py update"
        if args.baseline != DEFAULT_BASELINE:
            cmd += f" --baseline {args.baseline}"
        print("lint ratchet: the baseline must equal the counts, or a fixed finding becomes room for a new one. "
              f"Lower it with:\n    {cmd}\n  and commit {args.baseline}.")
    return 1 if failed or lowered else 0


def cmd_update(args):
    results = run_all()
    counts = {tool: count(f) for tool, (f, _n) in results.items()}
    write_json(args.baseline, baseline_doc(counts, {t: tool_version(t) for t in TOOLS}))
    for tool, c in counts.items():
        print(f"lint ratchet: {tool}: {sum(sum(v.values()) for v in c.values())} finding(s) in {len(c)} file(s)")
    print(f"lint ratchet: wrote {args.baseline}")
    return 0


def cmd_list(args):
    for tool, (findings, _n) in run_all(args.only).items():
        for f, key, line, msg in sorted(findings):
            print(f"{tool}: {f}:{line}: {key}: {msg.splitlines()[0][:200]}")
    return 0


def main(argv):
    p = argparse.ArgumentParser(prog="lint_ratchet.py", description=__doc__.split("\n", 1)[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "update", "list"):
        s = sub.add_parser(name)
        if name != "list":
            s.add_argument("--baseline", default=DEFAULT_BASELINE)
        if name != "update":
            s.add_argument("--only", choices=TOOLS)
    args = p.parse_args(argv[1:])
    try:
        return {"check": cmd_check, "update": cmd_update, "list": cmd_list}[args.cmd](args)
    except (LintError, OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"lint ratchet: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
