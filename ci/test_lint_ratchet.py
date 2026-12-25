#!/usr/bin/env python3
"""Tests of ci/lint_ratchet.py: python3 -m unittest discover -s ci -p 'test_lint_ratchet.py'

The linters are replaced by fakes on PATH that print canned JSON, so the tests
need neither shellcheck nor actionlint installed (git is needed)."""

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lint_ratchet as lr  # noqa: E402


def sc_comment(file, code, line=1, level="warning", message="msg"):
    return {"file": file, "line": line, "endLine": line, "column": 1, "endColumn": 2,
            "level": level, "code": code, "message": message, "fix": None}


def al_error(file, kind, line=1, message="msg"):
    return {"message": message, "filepath": file, "line": line, "column": 1, "kind": kind,
            "snippet": "", "end_column": 2}


class Parse(unittest.TestCase):
    def test_shellcheck_json1(self):
        text = json.dumps({"comments": [sc_comment("a.sh", 2086, 3), sc_comment("a.sh", 2155, 4)]})
        self.assertEqual([(f, c, l) for f, c, l, _ in lr.parse_shellcheck(text)],
                         [("a.sh", "SC2086", 3), ("a.sh", "SC2155", 4)])

    def test_shellcheck_empty(self):
        self.assertEqual(lr.parse_shellcheck(""), [])
        self.assertEqual(lr.parse_shellcheck('{"comments": []}'), [])

    def test_actionlint_keys(self):
        text = json.dumps([
            al_error(".github/workflows/t.yml", "shellcheck",
                     message="shellcheck reported issue in this script: SC2086:info:1:6: Double quote"),
            al_error(".github/workflows/t.yml", "expression", message="property \"x\" is not defined"),
            al_error("./.github/workflows/u.yml", "runner-label"),
        ])
        self.assertEqual([(f, k) for f, k, _l, _m in lr.parse_actionlint(text)], [
            (".github/workflows/t.yml", "shellcheck:SC2086"),
            (".github/workflows/t.yml", "expression"),
            (".github/workflows/u.yml", "runner-label"),
        ])

    def test_actionlint_null(self):
        self.assertEqual(lr.parse_actionlint("null"), [])

    def test_count(self):
        findings = [("a.sh", "SC2086", 1, ""), ("a.sh", "SC2086", 2, ""), ("b.sh", "SC2155", 1, "")]
        self.assertEqual(lr.count(findings), {"a.sh": {"SC2086": 2}, "b.sh": {"SC2155": 1}})


class Compare(unittest.TestCase):
    def test_new_file_new_code_and_rise(self):
        reg, imp = lr.compare({"a.sh": {"SC2086": 1}},
                              {"a.sh": {"SC2086": 2, "SC2155": 1}, "b.sh": {"SC2034": 1}})
        self.assertEqual(reg, [("a.sh", "SC2086", 1, 2), ("a.sh", "SC2155", None, 1), ("b.sh", "SC2034", None, 1)])
        self.assertEqual(imp, [])

    def test_same_code_moved_to_another_file_is_new(self):
        reg, imp = lr.compare({"a.sh": {"SC2086": 1}}, {"b.sh": {"SC2086": 1}})
        self.assertEqual(reg, [("b.sh", "SC2086", None, 1)])
        self.assertEqual(imp, [("a.sh", "SC2086", 1, 0)])

    def test_fall(self):
        reg, imp = lr.compare({"a.sh": {"SC2086": 3}}, {"a.sh": {"SC2086": 1}})
        self.assertEqual(reg, [])
        self.assertEqual(imp, [("a.sh", "SC2086", 3, 1)])


class Repo(unittest.TestCase):
    """A git repository with a few scripts and fake linters on PATH."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "repo")
        self.bin = os.path.join(self._tmp.name, "bin")
        os.makedirs(self.root)
        os.makedirs(self.bin)
        self._cwd = os.getcwd()
        self._path = os.environ.get("PATH", "")
        os.environ["PATH"] = self.bin + os.pathsep + self._path
        os.chdir(self.root)
        subprocess.run(["git", "init", "-q"], check=True)
        self.write("tools/a.sh", "#!/bin/bash\necho $1\n")
        self.write("tools/fake-gh", "#!/usr/bin/env bash\necho hi\n")
        self.write("tools/notes.zsh.sh", "#!/bin/zsh\necho hi\n")
        self.write("tools/helper.py", "#!/usr/bin/env python3\nprint(1)\n")
        self.write("tools/README", "plain text\n")
        self.write("untracked.sh", "#!/bin/sh\necho\n")
        self.write(".github/workflows/t.yml", "on: push\njobs: {}\n")
        subprocess.run(["git", "add", "tools", ".github"], check=True)
        self.sc_out = {"comments": []}
        self.al_out = []
        self.fake("shellcheck", "version: 0.11.0")
        self.fake("actionlint", "1.7.12")

    def tearDown(self):
        os.chdir(self._cwd)
        os.environ["PATH"] = self._path
        self._tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)

    def fake(self, name, version):
        data = os.path.join(self.bin, name + ".json")
        script = os.path.join(self.bin, name)
        with open(script, "w") as fh:
            fh.write(f"""#!{sys.executable}
import sys
if "--version" in sys.argv:
    print({version!r}); sys.exit(0)
with open({data!r}, "a") as log: pass
with open({data!r}) as f: out = f.read()
with open({data!r} + ".args", "w") as f: f.write("\\n".join(sys.argv[1:]))
sys.stdout.write(out)
sys.exit(1 if out.strip() not in ("", "[]", '{{"comments": []}}') else 0)
""")
        os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)

    def set_outputs(self):
        with open(os.path.join(self.bin, "shellcheck.json"), "w") as fh:
            json.dump(self.sc_out, fh)
        with open(os.path.join(self.bin, "actionlint.json"), "w") as fh:
            json.dump(self.al_out, fh)

    def run_main(self, *args):
        self.set_outputs()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = lr.main(["lint_ratchet.py"] + list(args))
        return rc, out.getvalue(), err.getvalue()

    def args_of(self, name):
        with open(os.path.join(self.bin, name + ".json.args")) as fh:
            return fh.read().split("\n")


class Shebang(unittest.TestCase):
    def test_shells(self):
        for line, want in [
            (b"#!/bin/sh\n", b"sh"),
            (b"#!/bin/bash -e\n", b"bash"),
            (b"#! /usr/bin/dash\n", b"dash"),
            (b"#!/bin/ksh\r\n", b"ksh"),
            (b"#!/usr/bin/env bash\n", b"bash"),
            (b"#!/usr/bin/env -S bash -e\n", b"bash"),
            (b"#!/usr/bin/env -Sbash\n", b"bash"),
            (b"#!/usr/bin/env -i PATH=/bin sh\n", b"sh"),
            (b"#!/usr/bin/env -u HOME bash\n", b"bash"),
            (b"#!/usr/bin/env /bin/sh\n", b"sh"),
        ]:
            self.assertEqual(lr.shebang_program(line), want, line)

    def test_programs_whose_names_end_in_a_shell_name_are_not_shells(self):
        for line in [b"#!/usr/bin/fish\n", b"#!/usr/bin/flash\n", b"#!/opt/ksh/bin/python\n",
                     b"#!/usr/bin/env python3\n", b"#!/usr/bin/env -S fish -l\n", b"#!/bin/bash5x\n",
                     b"#!/usr/local/bin/ksh-python\n"]:
            self.assertNotIn(lr.shebang_program(line), lr.SHELLS, line)

    def test_not_a_shebang(self):
        for line in [b"", b"plain text\n", b"#!\n", b"#!/usr/bin/env\n", b"#!/usr/bin/env -i\n", b"# !/bin/sh\n"]:
            self.assertIsNone(lr.shebang_program(line), line)

    def test_zsh(self):
        self.assertEqual(lr.shebang_program(b"#!/bin/zsh\n"), b"zsh")
        self.assertEqual(lr.shebang_program(b"#!/usr/bin/env zsh -f\n"), b"zsh")


class Discovery(Repo):
    def test_tracked_shell_scripts_only(self):
        self.assertEqual(lr.shell_scripts(lr.git_files()), ["tools/a.sh", "tools/fake-gh"])

    def test_shebangs_of_files_without_an_extension(self):
        self.write("tools/run-fish", "#!/usr/bin/fish\necho\n")
        self.write("tools/run-flash", "#!/usr/bin/flash\n")
        self.write("tools/run-py", "#!/opt/ksh/bin/python\n")
        self.write("tools/run-env-s", "#!/usr/bin/env -S bash -e\necho\n")
        self.write("tools/run-zsh", "#!/usr/bin/env zsh\necho\n")
        subprocess.run(["git", "add", "tools"], check=True)
        self.assertEqual(lr.shell_scripts(lr.git_files()), ["tools/a.sh", "tools/fake-gh", "tools/run-env-s"])

    def test_shellcheck_gets_the_scripts_at_warning_severity(self):
        self.run_main("update")
        args = self.args_of("shellcheck")
        self.assertIn("tools/a.sh", args)
        self.assertNotIn("untracked.sh", args)
        self.assertEqual(args[args.index("-S") + 1], "warning")

    def test_actionlint_gets_the_workflows(self):
        self.write(".github/actionlint.yaml", "self-hosted-runner:\n  labels: [vm-runner-linux]\n")
        self.run_main("update")
        args = self.args_of("actionlint")
        self.assertIn(".github/workflows/t.yml", args)
        self.assertIn("-config-file", args)
        self.assertIn("-pyflakes=", args)


class CheckEndToEnd(Repo):
    def baseline_with(self, sc, al):
        self.sc_out = {"comments": sc}
        self.al_out = al
        self.assertEqual(self.run_main("update")[0], 0)

    def test_update_then_check_passes(self):
        self.baseline_with([sc_comment("tools/a.sh", 2086)], [al_error(".github/workflows/t.yml", "expression")])
        with open(lr.DEFAULT_BASELINE) as fh:
            doc = json.load(fh)
        self.assertEqual(doc["shellcheck"], {"tools/a.sh": {"SC2086": 1}})
        self.assertEqual(doc["actionlint"], {".github/workflows/t.yml": {"expression": 1}})
        self.assertEqual(doc["shellcheck_version"], "0.11.0")
        self.assertEqual(doc["actionlint_version"], "1.7.12")
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 0, out)

    def test_new_shellcheck_finding_fails(self):
        self.baseline_with([sc_comment("tools/a.sh", 2086)], [])
        self.sc_out = {"comments": [sc_comment("tools/a.sh", 2086), sc_comment("tools/a.sh", 2046, line=7)]}
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL shellcheck tools/a.sh SC2046", out)
        self.assertIn("tools/a.sh:7:", out)

    def test_new_workflow_finding_fails(self):
        self.baseline_with([], [])
        self.al_out = [al_error(".github/workflows/t.yml", "shellcheck",
                                message="shellcheck reported issue in this script: SC2086:warning:1:1: x")]
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("shellcheck:SC2086", out)

    def test_fewer_findings_fail_with_the_command_that_lowers_the_baseline(self):
        self.baseline_with([sc_comment("tools/a.sh", 2086), sc_comment("tools/a.sh", 2086, line=2)],
                           [al_error(".github/workflows/t.yml", "expression")])
        self.sc_out = {"comments": [sc_comment("tools/a.sh", 2086)]}
        self.al_out = []
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL shellcheck tools/a.sh SC2086 fell from 2 to 1", out)
        self.assertIn("FAIL actionlint .github/workflows/t.yml expression fell from 1 to 0", out)
        self.assertIn("    python3 ci/lint_ratchet.py update\n", out)
        # The printed command makes the next check pass.
        self.assertEqual(self.run_main("update")[0], 0)
        self.assertEqual(self.run_main("check")[0], 0)

    def test_a_fix_cannot_pay_for_a_new_finding_elsewhere(self):
        self.baseline_with([sc_comment("tools/a.sh", 2086)], [])
        self.sc_out = {"comments": [sc_comment("tools/fake-gh", 2086)]}
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL shellcheck tools/fake-gh SC2086: 1 finding(s), new", out)
        self.assertIn("FAIL shellcheck tools/a.sh SC2086 fell from 1 to 0", out)

    def test_only_one_tool(self):
        self.baseline_with([], [])
        self.al_out = [al_error(".github/workflows/t.yml", "expression")]
        self.assertEqual(self.run_main("check", "--only", "shellcheck")[0], 0)
        self.assertEqual(self.run_main("check", "--only", "actionlint")[0], 1)

    def test_missing_baseline_is_an_error(self):
        rc, _, err = self.run_main("check")
        self.assertEqual(rc, 2)
        self.assertIn("lint_baseline.json", err)

    def test_linter_crash_is_an_error(self):
        self.baseline_with([], [])
        script = os.path.join(self.bin, "shellcheck")
        with open(script, "w") as fh:
            fh.write(f"#!{sys.executable}\nimport sys\nsys.exit(0 if '--version' in sys.argv else 3)\n")
        rc, _, err = self.run_main("check")
        self.assertEqual(rc, 2)
        self.assertIn("shellcheck failed", err)

    def test_version_mismatch_is_a_note(self):
        self.baseline_with([], [])
        self.fake("shellcheck", "version: 0.10.0")
        rc, out, _ = self.run_main("check")
        self.assertEqual(rc, 0)
        self.assertIn("note:", out)


if __name__ == "__main__":
    unittest.main()
