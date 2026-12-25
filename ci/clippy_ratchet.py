#!/usr/bin/env python3
"""Clippy warnings may fall but never rise: count them per lint against a committed baseline.

A crate with hundreds of existing warnings cannot turn on `-D warnings` in one
step. The ratchet lets CI start green and still refuse every new warning: it
counts the warnings of `cargo clippy --message-format=json` per lint and
compares the counts with `ci/clippy_baseline.json`, which must equal them.

Usage:
  ci/clippy_ratchet.py check  [--baseline B] [--record-to OUT] [--clippy-version V] JSON...
  ci/clippy_ratchet.py update [--baseline B] [--clippy-version V] JSON...
  ci/clippy_ratchet.py counts JSON...

  JSON      cargo's JSON message stream (stdout of `cargo clippy
            --message-format=json`); several files (one per clippy pass, e.g.
            a dev and a --release pass) are counted together. `-` is stdin.
  check     exit 1 when a lint's count differs from the baseline: a count
            that rose or a lint absent from the baseline is a regression, and
            a count that fell fails too, with the command that lowers the
            baseline (`update`), so that a fixed warning never becomes room
            for a new one. OUT (default target/clippy_baseline.json) receives
            the current counts as a baseline: CI uploads it, so the file to
            commit is at hand. A missing baseline file is an error (exit 2):
            count one with `update` and commit it.
  update    rewrite the baseline with the current counts (after lowering them
            or after a toolchain bump that renamed or added lints).
  counts    print the counts as JSON.

Run clippy with `-- --cap-lints warn` so that deny-by-default lints are counted
like the others and a non-zero cargo exit means the code did not compile. An
`error` message the stream still carries, or a stream without cargo's
`build-finished` record, or one that says the build failed, is a compile
failure: exit 2, nothing is compared (a crate that stopped compiling half way
would otherwise read as one with fewer warnings). With `--message-format=json`
rustc's errors are only in the JSON: the check prints them as rustc rendered
them (and as GitHub annotations under Actions), so the CI log shows why.

A warning is counted once per lint and primary location: `--all-targets`
compiles the library twice (lib and lib test) and reports each warning in it
twice. Warnings without a code are counted under `<no-code>`. A lint that
rustc reports under an error code (`unsafe_op_in_unsafe_fn`, E0133) is counted
under the lint's name when it is a warning.

Exit 0 the counts equal the baseline, 1 a count rose, fell, or a lint is new,
2 usage error, a missing or unreadable baseline, unreadable input or a compile
failure.

Python 3 standard library only. Every Rust repository that runs it holds this
same file, byte for byte, with its own ci/clippy_baseline.json.
"""

import argparse
import json
import os
import shlex
import sys

FORMAT = 1
NO_CODE = "<no-code>"
DEFAULT_BASELINE = os.path.join("ci", "clippy_baseline.json")
DEFAULT_RECORD = os.path.join("target", "clippy_baseline.json")
MAX_LOCATIONS = 20
MAX_ERRORS = 50
# rustc lints that report under an error code. A warning with one of these
# codes is the lint and is counted under its name; as an error the same code
# is the hard error (E0133: an unsafe operation outside an unsafe block).
# Keyed by the code, a regression would read "FAIL E0133", like a compile
# error.
WARNING_CODE_LINTS = {"E0133": "unsafe_op_in_unsafe_fn"}


class StreamError(Exception):
    """The JSON stream does not describe a finished, compiled clippy run.

    `errors` holds the compiler's error messages: (code, file, line, col, text, rendered)."""

    def __init__(self, text, errors=()):
        super().__init__(text)
        self.errors = list(errors)


def _primary(message):
    for span in message.get("spans") or []:
        if span.get("is_primary"):
            return span
    spans = message.get("spans") or []
    return spans[0] if spans else None


def read_stream(lines):
    """Warnings of one cargo JSON stream: a list of (code, file, line, col, text).

    Raises StreamError on a compile error or an unfinished or failed build."""
    warnings = []
    errors = []
    finished = None
    for raw in lines:
        raw = raw.strip()
        if not raw.startswith("{"):
            continue  # cargo can interleave plain text (a build script's output)
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        reason = rec.get("reason")
        if reason == "build-finished":
            finished = bool(rec.get("success"))
            continue
        if reason != "compiler-message":
            continue
        msg = rec.get("message") or {}
        level = msg.get("level")
        code = (msg.get("code") or {}).get("code") or NO_CODE
        span = _primary(msg)
        where = (span.get("file_name"), span.get("line_start"), span.get("column_start")) if span else (None, None, None)
        if level == "warning":
            code = WARNING_CODE_LINTS.get(code, code)
            warnings.append((code,) + where + (msg.get("message", ""),))
        elif level in ("error", "error: internal compiler error"):
            errors.append((code,) + where + (msg.get("message", ""), msg.get("rendered") or ""))
    if errors:
        first = errors[0]
        raise StreamError(
            f"{len(errors)} error(s): the code did not compile (first: {first[0]} at "
            f"{first[1]}:{first[2]}: {first[4]}). Run clippy with `-- --cap-lints warn` so lints stay warnings.",
            errors)
    if finished is None:
        raise StreamError("no build-finished record: clippy did not run to the end (killed, or not --message-format=json)")
    if not finished:
        raise StreamError("cargo reports the build failed")
    return warnings


def print_errors(errors, out=None):
    """The compiler's errors as rustc rendered them, and as GitHub annotations under Actions."""
    out = out or sys.stdout
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    for code, file, line, col, text, rendered in errors[:MAX_ERRORS]:
        print(rendered.rstrip() or f"error[{code}]: {text} at {file}:{line}:{col}", file=out)
        if annotate:
            title = f"error[{code}]" if code != NO_CODE else "error"
            body = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            where = f"file={file},line={line},col={col}," if file else ""
            print(f"::error {where}title={title}::{body}", file=out)
    if len(errors) > MAX_ERRORS:
        print(f"... {len(errors) - MAX_ERRORS} more error(s)", file=out)


def read_files(paths):
    warnings = []
    for path in paths:
        if path == "-":
            warnings.extend(read_stream(sys.stdin))
        else:
            with open(path, encoding="utf-8", errors="replace") as fh:
                warnings.extend(read_stream(fh))
    return warnings


def count(warnings):
    """Counts per lint, each (lint, location, text) once."""
    seen = set()
    counts = {}
    for w in warnings:
        if w in seen:
            continue
        seen.add(w)
        counts[w[0]] = counts.get(w[0], 0) + 1
    return dict(sorted(counts.items()))


def locations(warnings, code):
    out = []
    for w in sorted(set(w for w in warnings if w[0] == code), key=lambda w: (str(w[1]), w[2] or 0, w[3] or 0)):
        out.append(f"{w[1]}:{w[2]}:{w[3]}: {w[4]}")
    return out


def compare(baseline, current):
    """(regressions, improvements): lists of (lint, baseline count or None, current count)."""
    regressions, improvements = [], []
    for code, n in current.items():
        b = baseline.get(code)
        if b is None or n > b:
            regressions.append((code, b, n))
        elif n < b:
            improvements.append((code, b, n))
    for code, b in baseline.items():
        if code not in current and b > 0:
            improvements.append((code, b, 0))
    return sorted(regressions), sorted(improvements)


def load_baseline(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("lints"), dict):
        raise ValueError(f"{path}: not a clippy ratchet baseline of format {FORMAT}")
    return data


def baseline_doc(counts, clippy_version):
    return {
        "format": FORMAT,
        "clippy": clippy_version or "",
        "note": "Counts of `cargo clippy` warnings per lint (ci/clippy_ratchet.py). Lower a count when "
                "you remove warnings: python3 ci/clippy_ratchet.py update <clippy JSON>.",
        "total": sum(counts.values()),
        "lints": counts,
    }


def write_json(path, doc):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=False)
        fh.write("\n")


def print_counts(counts, out=None):
    out = out or sys.stdout
    width = max([len(c) for c in counts] + [4])
    for code, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {code:<{width}}  {n}", file=out)
    print(f"  {'total':<{width}}  {sum(counts.values())}", file=out)


def update_command(args):
    """The one command that rewrites the baseline from this run's JSON."""
    cmd = ["python3", "ci/clippy_ratchet.py", "update"]
    if args.baseline != DEFAULT_BASELINE:
        cmd += ["--baseline", args.baseline]
    if args.clippy_version:
        cmd += ["--clippy-version", args.clippy_version]
    return " ".join(shlex.quote(c) for c in cmd + list(args.json))


def cmd_check(args):
    warnings = read_files(args.json)
    current = count(warnings)
    # The current counts, as a baseline: CI uploads the file, so the run that
    # changes a count also hands over the baseline to commit.
    write_json(args.record_to, baseline_doc(current, args.clippy_version))
    if not os.path.isfile(args.baseline):
        print(f"clippy ratchet: no {args.baseline}: {sum(current.values())} warning(s) in {len(current)} lint(s)", file=sys.stderr)
        print_counts(current, sys.stderr)
        print(f"clippy ratchet: count the baseline and commit it: {update_command(args)}", file=sys.stderr)
        return 2
    base = load_baseline(args.baseline)
    if args.clippy_version and base.get("clippy") and base["clippy"] != args.clippy_version:
        print(f"clippy ratchet: note: the baseline was counted with {base['clippy']!r}, this run is {args.clippy_version!r}; "
              "a new toolchain can add or rename lints (refresh with `update` in the change that bumps it).")
    regressions, improvements = compare(base["lints"], current)
    for code, b, n in regressions:
        what = "new lint" if b is None else f"rose from {b}"
        print(f"clippy ratchet: FAIL {code}: {n} warning(s), {what}")
        locs = locations(warnings, code)
        for loc in locs[:MAX_LOCATIONS]:
            print(f"    {loc}")
        if len(locs) > MAX_LOCATIONS:
            print(f"    ... {len(locs) - MAX_LOCATIONS} more")
    for code, b, n in improvements:
        print(f"clippy ratchet: FAIL {code} fell from {b} to {n}: lower the baseline in this change")
    total = sum(current.values())
    print(f"clippy ratchet: {total} warning(s) in {len(current)} lint(s); baseline {base.get('total', sum(base['lints'].values()))}; "
          f"{len(regressions)} regression(s), {len(improvements)} count(s) below the baseline")
    if improvements:
        print("clippy ratchet: the baseline must equal the counts, or a fixed warning becomes room for a new one. "
              f"Lower it with:\n    {update_command(args)}\n"
              f"  and commit {args.baseline} (in CI, the clippy-baseline artifact is that file: {args.record_to}).")
    return 1 if regressions or improvements else 0


def cmd_update(args):
    current = count(read_files(args.json))
    write_json(args.baseline, baseline_doc(current, args.clippy_version))
    print(f"clippy ratchet: wrote {args.baseline}: {sum(current.values())} warning(s) in {len(current)} lint(s)")
    print_counts(current)
    return 0


def cmd_counts(args):
    print(json.dumps(count(read_files(args.json)), indent=2))
    return 0


def main(argv):
    p = argparse.ArgumentParser(prog="clippy_ratchet.py", description=__doc__.split("\n", 1)[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "update", "counts"):
        s = sub.add_parser(name)
        s.add_argument("json", nargs="+")
        if name != "counts":
            s.add_argument("--baseline", default=DEFAULT_BASELINE)
            s.add_argument("--clippy-version", default="")
        if name == "check":
            s.add_argument("--record-to", default=DEFAULT_RECORD)
    args = p.parse_args(argv[1:])
    try:
        return {"check": cmd_check, "update": cmd_update, "counts": cmd_counts}[args.cmd](args)
    except StreamError as e:
        print_errors(e.errors)
        print(f"clippy ratchet: {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"clippy ratchet: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
