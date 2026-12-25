#!/usr/bin/env python3
"""Fail when a GitHub Actions step or job is soft (`continue-on-error`) without saying why.

A soft step concludes `success` even when its command failed, and a release
judges a workflow by its run's conclusion: a soft test or gate
step that nothing reads makes a failed gate pass. Every soft step therefore
carries a comment naming its class, and the lint checks what it can of that
claim.

Usage:
  ci/soft_step_lint.py                  # .github/workflows/*.y*ml and action.y*ml of this repository
  ci/soft_step_lint.py FILE...          # the named workflow or composite-action files
  ci/soft_step_lint.py --list FILE...   # every soft site with its class, no verdict

Exit 0 when every site is explained, 1 on a violation, 2 on a usage error.
Python 3 standard library only (no YAML parser: comments are the point, and
YAML parsers drop them). The canonical copy is edamame_app/ci/soft_step_lint.py;
every other repository holds a byte-identical copy.

The comment
-----------
Each `continue-on-error:` whose value is anything but the literal `false`
(`true`, or an expression) carries, trailing on the same line or alone on the
line directly above it:

    # soft: <class>, <reason>

Classes:

  diagnostic           Collects evidence or cleans up: log and session dumps,
                       artifact uploads and downloads, summaries, debug-symbol
                       uploads, notifications, teardown, best-effort setup or
                       housekeeping whose failure the step it serves reports.
  judged-elsewhere     A test or gate whose outcome is read and failed on
                       later. The lint requires (a) the step has an `id`, and a
                       later step of the same job references
                       `steps.<id>.outcome|conclusion|outputs` (in `if:`,
                       `env:` or `run:`; a failure-sense test in `if:`, never
                       one that runs only on success) and can exit non-zero
                       (`exit 1`, `exit "$rc"`, `throw`, `core.setFailed`),
                       directly or through a chain of steps that read each
                       other's outputs, none of them soft itself. A step
                       expected to fail says `negative test` in its reason:
                       its judge runs when it succeeded. Or (b) the
                       comment names `job:<job-id>`, a job of the same
                       workflow that lists this job in `needs`, is not soft
                       itself, and has a step that is not soft and can fail
                       (an exit as above, or a gate-like command such as a
                       check_*.py script). A job reads another job's steps
                       through artifacts or job outputs, which the lint cannot
                       follow: the reason says what the job reads.
  matrix-experimental  Job-level only, on a job with a `strategy.matrix`: a
                       matrix leg on a platform not yet supported. A literal
                       `true` makes every leg soft: the reason then says
                       `advisory` (a decision that the job does not block).

What is a gate (rule V4)
------------------------
A diagnostic label on a gate-like step is refused unless the reason contains
the word `advisory` (a deliberate, documented decision that the check does not
block). A step is gate-like when any of these match:

  name     tests?, testing, gate, verify, verification, validate, validation,
           checks?, lint, audit, scan, smoke, e2e, benchmark, baseline,
           signature, notarize/notarise, checksums?, assert -- unless the
           name starts with a diagnostic verb (upload, download, dump,
           collect, capture, print, show, display, summarize, clean,
           teardown, stop, notify, slack, save, cache, archive, report,
           stamp, install, set up, setup, add, send, generate, prepare,
           finalize).
  run      cargo test|nextest|clippy|deny|audit, cargo fmt --check,
           flutter test|analyze, dart test|analyze, pytest,
           python -m pytest|unittest, npm test, npm run test,
           npx cypress|playwright|jest|vitest, go test, make <...test...>,
           codesign --verify / -v, spctl, sha256sum|shasum -c, gpg --verify,
           notarytool, actionlint, shellcheck, ci_run_flutter_test.sh,
           a script under test/ or tests/, a check_*.sh|py script.
  uses     cypress-io/github-action (unless the name starts with a
           diagnostic verb, as for names); any action whose `with:` sets an
           `exit_on_*` or `fail_on_*` input to true, whatever the name (those
           inputs exist to fail the step).

Violations
----------
  V1  continue-on-error without a `# soft:` comment
  V2  unknown class, or no reason after the class
  V3  judged-elsewhere without a reader the lint can find
  V4  diagnostic on a gate-like step without `advisory` in the reason
  V5  matrix-experimental on a step, on a job without a matrix, or with a
      literal `true` and no `advisory` in the reason
  V6  a `continue-on-error` key the lint could not place in a step or a job
      (a flow mapping, a quoted key, an unusual indent): write the step in
      block style
"""

import glob
import os
import re
import sys

LINT_VERSION = "2"

CLASSES = ("diagnostic", "judged-elsewhere", "matrix-experimental")
SOFT_RE = re.compile(r"#\s*soft:\s*(?P<body>.*)$")
KEY_RE = re.compile(r"^(?P<indent>\s*)(?P<dash>-\s+)?(?P<key>[A-Za-z0-9_.-]+)\s*:(?:\s+(?P<val>.*))?$")
BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")

GATE_NAME = re.compile(
    r"(?i)\b(tests?|testing|gate|verify|verification|validate|validation|checks?|lint|audit|scan|smoke|e2e|"
    r"benchmark|baseline|signature|notari[sz]\w*|checksums?|assert\w*)\b"
)
DIAGNOSTIC_VERB = re.compile(
    r"(?i)^(upload|download|dump|collect|capture|print|show|display|summari[sz]e|summary|clean\w*|tear\s*down|teardown|"
    r"stop|notify|slack|save|cache|archive|report|stamp|install|set\s*up|setup|add|send|generate|prepare|finali[sz]e)\b"
)
GATE_RUN = [
    re.compile(p)
    for p in (
        r"\bcargo\s+(\+\S+\s+)?(test|nextest|clippy|deny|audit)\b",
        r"\bcargo\s+(\+\S+\s+)?fmt\b[^\n]*--check",
        r"\bflutter\s+(test|analyze)\b",
        r"\bdart\s+(test|analyze)\b",
        r"\bpytest\b",
        r"\bpython3?\s+-m\s+(pytest|unittest)\b",
        r"\bnpm\s+(run\s+)?test\b",
        r"\bnpx\s+(cypress|playwright|jest|vitest)\b",
        r"\bgo\s+test\b",
        r"\bmake\s+[^\n;&|]*test",
        r"\bcodesign\s+[^\n;&|]*(--verify|\s-v\b)",
        r"\bspctl\b",
        r"\b(sha256sum|shasum)\b[^\n;&|]*\s(-c|--check)\b",
        r"\bgpg\s+--verify\b",
        r"\bnotarytool\b",
        r"\bactionlint\b",
        r"\bshellcheck\b",
        r"ci_run_flutter_test\.sh",
        r"(^|[\s/\"'])tests?/[\w./-]+\.(sh|py)\b",
        r"(^|[\s/\"'])check_[\w-]+\.(sh|py)\b",
    )
]
GATE_USES = re.compile(r"cypress-io/github-action")
GATE_WITH = re.compile(r"^\s*(exit_on_\w+|fail_on_\w+)\s*:\s*['\"]?(true|\$\{\{)", re.IGNORECASE)
READER_EXIT = re.compile(r"\bexit\s+(\"?\$|'?\$|[1-9])|\bthrow\b|setFailed|\bexit\s+\$\{")
NEGATIVE_RE = re.compile(r"(?i)\bnegative test\b")
COE_TOKEN = re.compile(r"(^|[\s{,\-])[\"']?continue-on-error[\"']?\s*:\s*(?P<val>[^,}#]*)")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _content(line):
    s = line.strip()
    return bool(s) and not s.startswith("#")


def _strip_comment(value):
    out, quote = [], None
    for i, ch in enumerate(value):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            return "".join(out).rstrip(), value[i:]
        out.append(ch)
    return "".join(out).rstrip(), ""


class Block:
    """A job or a step: its raw lines and a few keys read from them."""

    def __init__(self, kind, start, indent):
        self.kind = kind  # "job" | "step"
        self.start = start  # 0-based line index of the first line
        self.end = start
        self.key_indent = indent
        self.keys = {}  # key -> (line index, value text, trailing comment)
        self.steps = []
        self.job_id = None

    def text(self, lines):
        return "\n".join(l for l in lines[self.start:self.end + 1] if not l.strip().startswith("#"))


def _read_mapping(lines, start, end, key_indent, block):
    """Read the keys at key_indent between start and end (inclusive) into block.keys."""
    i = start
    while i <= end:
        line = lines[i]
        if not _content(line):
            i += 1
            continue
        m = KEY_RE.match(line)
        ind = _indent(line) + (len(m.group("dash")) if m and m.group("dash") else 0)
        if m and ind == key_indent:
            val, comment = _strip_comment(m.group("val") or "")
            if BLOCK_SCALAR.match(val or ""):
                j = i + 1
                body = []
                while j <= end and (not lines[j].strip() or _indent(lines[j]) > key_indent):
                    body.append(lines[j].strip())
                    j += 1
                block.keys[m.group("key")] = (i, "\n".join(body), comment)
                i = j
                continue
            block.keys[m.group("key")] = (i, val, comment)
        i += 1


def _block_end(lines, start, indent):
    """Last line index of the block starting at `start` whose siblings sit at `indent`."""
    end = start
    j = start + 1
    while j < len(lines):
        if _content(lines[j]):
            if _indent(lines[j]) <= indent:
                break
            end = j
        j += 1
    return end


def _parse_steps(lines, steps_line, steps_end, job):
    """Steps of a `steps:` sequence whose header is at steps_line."""
    i = steps_line + 1
    dash_indent = None
    while i <= steps_end:
        line = lines[i]
        if not _content(line):
            i += 1
            continue
        stripped = line.lstrip(" ")
        if stripped.startswith("- ") or stripped == "-":
            ind = _indent(line)
            if dash_indent is None:
                dash_indent = ind
            if ind == dash_indent:
                step = Block("step", i, ind + 2)
                step.end = _block_end(lines, i, ind)
                step.end = min(step.end, steps_end)
                step.job_id = job.job_id
                _read_mapping(lines, i, step.end, ind + 2, step)
                job.steps.append(step)
                i = step.end + 1
                continue
        i += 1


def parse(path):
    """Jobs of a workflow (`jobs:`) or the pseudo-job of a composite action (`runs:`)."""
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    jobs = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if _content(line) and _indent(line) == 0:
            m = KEY_RE.match(line)
            key = m.group("key") if m else None
            end = _block_end(lines, i, 0)
            if key == "jobs":
                j = i + 1
                job_indent = None
                while j <= end:
                    if _content(lines[j]):
                        if job_indent is None:
                            job_indent = _indent(lines[j])
                        if _indent(lines[j]) == job_indent:
                            jm = KEY_RE.match(lines[j])
                            job = Block("job", j, None)
                            job.job_id = jm.group("key") if jm else lines[j].strip().rstrip(":")
                            job.end = _block_end(lines, j, job_indent)
                            _collect_job(lines, job)
                            jobs.append(job)
                            j = job.end + 1
                            continue
                    j += 1
            elif key == "runs":
                job = Block("job", i, None)
                job.job_id = "runs"
                job.end = end
                _collect_job(lines, job)
                jobs.append(job)
            i = end + 1
            continue
        i += 1
    return lines, jobs


def _collect_job(lines, job):
    prop_indent = None
    for k in range(job.start + 1, job.end + 1):
        if _content(lines[k]):
            prop_indent = _indent(lines[k])
            break
    if prop_indent is None:
        return
    job.key_indent = prop_indent
    _read_mapping(lines, job.start + 1, job.end, prop_indent, job)
    if "steps" in job.keys:
        steps_line = job.keys["steps"][0]
        steps_indent = _indent(lines[steps_line])
        steps_end = steps_line
        for k in range(steps_line + 1, job.end + 1):
            if not _content(lines[k]):
                continue
            ind = _indent(lines[k])
            if ind > steps_indent or (ind == steps_indent and lines[k].lstrip(" ").startswith("-")):
                steps_end = k
                continue
            break
        _parse_steps(lines, steps_line, steps_end, job)


def soft_comment(lines, line_index, trailing):
    m = SOFT_RE.search(trailing or "")
    if m:
        return m.group("body").strip()
    k = line_index - 1
    if k >= 0:
        prev = lines[k].strip()
        if prev.startswith("#"):
            m = SOFT_RE.search(prev)
            if m:
                return m.group("body").strip()
    return None


def gate_like(step, lines):
    name = step.keys.get("name", (0, "", ""))[1].strip("'\"")
    if name and GATE_NAME.search(name) and not DIAGNOSTIC_VERB.search(name):
        return "name"
    run = step.keys.get("run", (0, "", ""))[1]
    for pat in GATE_RUN:
        if pat.search(run):
            return "run"
    uses = step.keys.get("uses", (0, "", ""))[1]
    if uses and GATE_USES.search(uses) and not (name and DIAGNOSTIC_VERB.search(name)):
        return "uses"
    if "with" in step.keys:
        for line in lines[step.keys["with"][0] + 1: step.end + 1]:
            if GATE_WITH.match(line):
                return "with"
    return None


def is_soft(block):
    """Whether the block carries a continue-on-error other than the literal false."""
    if "continue-on-error" not in block.keys:
        return False
    return block.keys["continue-on-error"][1].strip().strip("'\"").lower() != "false"


def _code(text):
    """Text without whole-line comments and trailing YAML/shell comments."""
    out = []
    for line in text.split("\n"):
        if line.strip().startswith("#"):
            continue
        out.append(_strip_comment(line)[0])
    return "\n".join(out)


def _reads(step, sid, lines, negative=False):
    """Whether `step` reads the outcome of step `sid` in a way that can fail on it.

    In `if:` only a failure-sense test counts (`outcome|conclusion != 'success'`,
    `== 'failure'`) or any use of the step's outputs: a step that runs only
    when `sid` succeeded is not its judge, whatever its script mentions. For a
    negative test (a step expected to fail) the senses swap: the judge runs
    when it succeeded. In `run:` and `env:` any reference counts (the script
    decides); comments do not."""
    ref = re.escape(sid)
    cond = step.keys.get("if", (0, "", ""))[1]
    fail_sense = re.search(r"steps\.%s\.(outcome|conclusion)\s*(!=\s*['\"]success['\"]|==\s*['\"]failure['\"])" % ref, cond)
    success_sense = re.search(r"steps\.%s\.(outcome|conclusion)\s*(==\s*['\"]success['\"]|!=\s*['\"]failure['\"])" % ref, cond)
    if negative:
        fail_sense, success_sense = success_sense, fail_sense
    if fail_sense:
        return True
    if success_sense:
        return False  # runs only in the expected state: it cannot judge the other one
    if re.search(r"steps\.%s\.outputs\b" % ref, cond):
        return True
    rest = _code(step.keys.get("run", (0, "", ""))[1])
    if "env" in step.keys:
        k = step.keys["env"][0]
        rest += "\n" + _code("\n".join(lines[k + 1: step.end + 1]))
    return bool(re.search(r"steps\.%s\.(outcome|conclusion|outputs)\b" % ref, rest))


def find_reader(step, job, lines, negative=False):
    """Name of a later step that fails the job on this step's outcome, or None."""
    if "id" not in step.keys:
        return None
    later = [s for s in job.steps if s.start > step.start]
    frontier_root = step.keys["id"][1].strip("'\"")
    frontier = [frontier_root]
    seen = set()
    while frontier:
        cur = frontier.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        for s in later:
            if is_soft(s) or not _reads(s, cur, lines, negative and cur == frontier_root):
                continue
            run = _code(s.keys.get("run", (0, "", ""))[1])
            if READER_EXIT.search(run):
                return s.keys.get("name", (0, "<unnamed step>", ""))[1].strip("'\"")
            if "id" in s.keys:
                frontier.append(s.keys["id"][1].strip("'\""))
    return None


def downstream_job(job_name, all_jobs, lines):
    for j in all_jobs:
        if j.job_id != job_name:
            continue
        return j
    return None


def job_can_fail(job):
    """Name of a step of `job` that is not soft and can fail the job, or None."""
    for s in job.steps:
        if is_soft(s):
            continue
        run = _code(s.keys.get("run", (0, "", ""))[1])
        if READER_EXIT.search(run) or any(p.search(run) for p in GATE_RUN):
            return s.keys.get("name", (0, "<unnamed step>", ""))[1].strip("'\"")
    return None


def scalar_body_lines(lines):
    """0-based indexes of the lines inside block scalars (`key: |`, `- >-`)."""
    body = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        if _content(line):
            m = KEY_RE.match(line)
            if m:
                val = _strip_comment(m.group("val") or "")[0]
            else:
                st = line.lstrip(" ")
                val = _strip_comment(st[1:].strip())[0] if st.startswith("-") else ""
            if val and BLOCK_SCALAR.match(val):
                ind = _indent(line)
                j = i + 1
                while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > ind):
                    body.add(j)
                    j += 1
                i = j
                continue
        i += 1
    return body


def lint_file(path):
    lines, jobs = parse(path)
    findings = []  # (line, level, job, step, class, verdict, detail)

    def site(block, level, job):
        if "continue-on-error" not in block.keys:
            return
        li, val, trailing = block.keys["continue-on-error"]
        if val.strip().strip("'\"").lower() == "false":
            return
        name = block.keys.get("name", (0, "", ""))[1].strip("'\"") if level == "step" else job.job_id
        if level == "step" and not name:
            name = block.keys.get("uses", (0, "", ""))[1] or block.keys.get("run", (0, "", ""))[1].split("\n")[0][:60]
        body = soft_comment(lines, li, trailing)
        rec = {"file": path, "line": li + 1, "level": level, "job": job.job_id, "step": name, "class": None, "violation": None, "detail": ""}
        if body is None:
            rec["violation"] = "V1"
            rec["detail"] = "continue-on-error without a '# soft: <class>, <reason>' comment"
            findings.append(rec)
            return
        m = re.match(r"(?P<cls>[a-z-]+)\s*,\s*(?P<reason>.*)$", body)
        if not m or m.group("cls") not in CLASSES or not m.group("reason").strip():
            rec["violation"] = "V2"
            rec["detail"] = f"malformed soft comment {body!r}: expected one of {', '.join(CLASSES)}, then a comma and a reason"
            findings.append(rec)
            return
        cls, reason = m.group("cls"), m.group("reason").strip()
        rec["class"] = cls
        if cls == "matrix-experimental" and level == "step":
            rec["violation"] = "V5"
            rec["detail"] = "matrix-experimental is a job-level class"
        elif cls == "matrix-experimental" and not (
                "strategy" in block.keys
                and any(re.match(r"^\s+matrix\s*:", l) for l in lines[block.keys["strategy"][0] + 1: block.end + 1])):
            rec["violation"] = "V5"
            rec["detail"] = "matrix-experimental on a job without a strategy.matrix"
        elif cls == "matrix-experimental" and "matrix." not in val and not re.search(r"(?i)\badvisory\b", reason):
            rec["violation"] = "V5"
            rec["detail"] = "a literal continue-on-error makes every leg soft: name the leg with ${{ matrix.* }}, or say why the job is advisory"
        elif cls == "judged-elsewhere":
            jm = re.search(r"\bjob:([A-Za-z0-9_-]+)", reason)
            if jm:
                target = downstream_job(jm.group(1), jobs, lines)
                needs = target.keys.get("needs", (0, "", ""))[1] if target else ""
                needs_text = needs if needs else ""
                if target and "needs" in target.keys and not needs_text:
                    k = target.keys["needs"][0]
                    needs_text = " ".join(l.strip() for l in lines[k + 1: target.end + 1] if l.strip().startswith("-"))
                if not target:
                    rec["violation"] = "V3"
                    rec["detail"] = f"job:{jm.group(1)} is not a job of this workflow"
                elif not re.search(r"(^|[\s\[,'\"-])%s($|[\s\],'\"])" % re.escape(job.job_id), needs_text):
                    rec["violation"] = "V3"
                    rec["detail"] = f"job:{jm.group(1)} does not need {job.job_id}"
                elif is_soft(target):
                    rec["violation"] = "V3"
                    rec["detail"] = f"job:{jm.group(1)} is soft itself: its failure fails nothing"
                elif not job_can_fail(target):
                    rec["violation"] = "V3"
                    rec["detail"] = f"job:{jm.group(1)} has no step that is not soft and can fail"
                else:
                    rec["detail"] = f"read by job {jm.group(1)} (step {job_can_fail(target)!r})"
            elif level == "job":
                rec["violation"] = "V3"
                rec["detail"] = "a judged-elsewhere job names its reader as job:<job-id>"
            else:
                reader = find_reader(block, job, lines, negative=bool(NEGATIVE_RE.search(reason)))
                if reader:
                    rec["detail"] = f"read by step {reader!r}"
                elif "id" not in block.keys:
                    rec["violation"] = "V3"
                    rec["detail"] = "judged-elsewhere step without an id: no later step can read its outcome"
                else:
                    rec["violation"] = "V3"
                    rec["detail"] = "no later step reads steps.%s and can exit non-zero" % block.keys["id"][1]
        elif cls == "diagnostic" and level == "step":
            why = gate_like(block, lines)
            if why and not re.search(r"(?i)\badvisory\b", reason):
                rec["violation"] = "V4"
                rec["detail"] = f"gate-like step (by {why}) labelled diagnostic; make it fail, judge it, or say why it is advisory"
        findings.append(rec)

    for job in jobs:
        site(job, "job", job)
        for step in job.steps:
            site(step, "step", job)
    placed = {}
    for job in jobs:
        for b in [job] + job.steps:
            if "continue-on-error" in b.keys:
                placed[b.keys["continue-on-error"][0]] = True
    in_scalar = scalar_body_lines(lines)
    for i, line in enumerate(lines):
        if i in placed or i in in_scalar or not _content(line):
            continue
        code, _ = _strip_comment(line)
        m = COE_TOKEN.search(code)
        if not m or m.group("val").strip().strip("'\"").lower() == "false":
            continue
        findings.append({"file": path, "line": i + 1, "level": "?", "job": "?", "step": code.strip()[:60],
                         "class": None, "violation": "V6",
                         "detail": "continue-on-error the lint could not place in a step or job: write it in block style"})
    findings.sort(key=lambda r: r["line"])
    return findings


def default_paths(root="."):
    paths = sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml")) +
                   glob.glob(os.path.join(root, ".github", "workflows", "*.yaml")))
    for name in ("action.yml", "action.yaml"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            paths.append(p)
    return paths


def main(argv):
    args = argv[1:]
    list_only = False
    if args and args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if args and args[0] == "--list":
        list_only = True
        args = args[1:]
    paths = args or default_paths()
    if not paths:
        print("soft_step_lint: no workflow files found", file=sys.stderr)
        return 2
    total = violations = 0
    for path in paths:
        if not os.path.isfile(path):
            print(f"soft_step_lint: {path}: not a file", file=sys.stderr)
            return 2
        for rec in lint_file(path):
            total += 1
            where = f"{rec['file']}:{rec['line']}: [{rec['job']}] {rec['level']} {rec['step']!r}"
            if list_only:
                print(f"{where}: {rec['class'] or '-'} {rec['violation'] or ''} {rec['detail']}".rstrip())
            elif rec["violation"]:
                violations += 1
                print(f"{where}: {rec['violation']} {rec['detail']}")
    if not list_only:
        print(f"soft_step_lint v{LINT_VERSION}: {len(paths)} file(s), {total} soft site(s), {violations} violation(s)")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
