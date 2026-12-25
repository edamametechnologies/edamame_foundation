#!/usr/bin/env python3
"""Tests of ci/clippy_ratchet.py: python3 -m unittest discover -s ci -p 'test_clippy_ratchet.py'"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clippy_ratchet as cr  # noqa: E402


def msg(code, file="src/lib.rs", line=1, col=1, level="warning", text="some lint", target="lib"):
    return json.dumps({
        "reason": "compiler-message",
        "package_id": "path+file:///w#crate@0.1.0",
        "target": {"kind": [target], "name": "crate"},
        "message": {
            "level": level,
            "message": text,
            "code": {"code": code, "explanation": None} if code else None,
            "spans": [
                {"file_name": "src/other.rs", "line_start": 99, "column_start": 9, "is_primary": False},
                {"file_name": file, "line_start": line, "column_start": col, "is_primary": True},
            ],
            "children": [],
            "rendered": f"{level}: {text}",
        },
    })


FINISHED = json.dumps({"reason": "build-finished", "success": True})
FAILED = json.dumps({"reason": "build-finished", "success": False})
ARTIFACT = json.dumps({"reason": "compiler-artifact", "target": {"name": "crate"}})


def stream(*lines):
    return "\n".join(lines) + "\n"


class Workdir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self._cwd = os.getcwd()
        os.chdir(self.dir)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cr.main(["clippy_ratchet.py"] + list(args))
        return rc, out.getvalue(), err.getvalue()

    def baseline(self, lints, clippy=""):
        return self.write("ci/clippy_baseline.json", json.dumps(cr.baseline_doc(lints, clippy)))


class Counting(unittest.TestCase):
    def test_counts_per_lint(self):
        w = cr.read_stream(stream(
            ARTIFACT,
            msg("clippy::needless_return", line=1),
            msg("clippy::needless_return", line=2),
            msg("dead_code", line=3),
            FINISHED).splitlines())
        self.assertEqual(cr.count(w), {"clippy::needless_return": 2, "dead_code": 1})

    def test_lib_and_lib_test_report_the_same_warning_once(self):
        w = cr.read_stream(stream(
            msg("clippy::needless_return", line=5, target="lib"),
            msg("clippy::needless_return", line=5, target="test"),
            FINISHED).splitlines())
        self.assertEqual(cr.count(w), {"clippy::needless_return": 1})

    def test_primary_span_is_the_location(self):
        w = cr.read_stream(stream(msg("dead_code", file="src/a.rs", line=7, col=3), FINISHED).splitlines())
        self.assertEqual(w[0][1:4], ("src/a.rs", 7, 3))

    def test_warning_without_code(self):
        w = cr.read_stream(stream(msg(None), FINISHED).splitlines())
        self.assertEqual(cr.count(w), {cr.NO_CODE: 1})

    def test_a_lint_reported_under_an_error_code_is_counted_by_its_name(self):
        # unsafe_op_in_unsafe_fn (-W, or capped by --cap-lints warn) comes as a
        # warning with code E0133, the code of the hard error.
        w = cr.read_stream(stream(
            msg("E0133", line=4, text="call to unsafe function `f` is unsafe and requires unsafe block"),
            FINISHED).splitlines())
        self.assertEqual(cr.count(w), {"unsafe_op_in_unsafe_fn": 1})

    def test_the_error_e0133_stays_a_compile_error(self):
        with self.assertRaises(cr.StreamError) as ctx:
            cr.read_stream(stream(
                msg("E0133", level="error", text="call to unsafe function `f` is unsafe and requires unsafe block"),
                FAILED).splitlines())
        self.assertEqual(ctx.exception.errors[0][0], "E0133")

    def test_notes_and_plain_text_are_ignored(self):
        w = cr.read_stream(stream(
            "   Compiling crate v0.1.0",
            "{not json",
            msg("dead_code", level="note"),
            msg("dead_code", level="help"),
            FINISHED).splitlines())
        self.assertEqual(cr.count(w), {})


class StreamErrors(unittest.TestCase):
    def test_compile_error_is_not_a_clean_run(self):
        with self.assertRaises(cr.StreamError):
            cr.read_stream(stream(msg("E0425", level="error", text="cannot find value"), FAILED).splitlines())

    def test_uncapped_deny_lint_is_an_error(self):
        with self.assertRaises(cr.StreamError) as ctx:
            cr.read_stream(stream(msg("clippy::absurd_extreme_comparisons", level="error"), FAILED).splitlines())
        self.assertIn("cap-lints", str(ctx.exception))

    def test_missing_build_finished(self):
        with self.assertRaises(cr.StreamError):
            cr.read_stream(stream(msg("dead_code")).splitlines())

    def test_failed_build_without_error_message(self):
        with self.assertRaises(cr.StreamError):
            cr.read_stream(stream(msg("dead_code"), FAILED).splitlines())


class Compare(unittest.TestCase):
    def test_equal(self):
        self.assertEqual(cr.compare({"a": 2}, {"a": 2}), ([], []))

    def test_rise_and_new(self):
        reg, imp = cr.compare({"a": 2, "b": 1}, {"a": 3, "b": 1, "c": 1})
        self.assertEqual(reg, [("a", 2, 3), ("c", None, 1)])
        self.assertEqual(imp, [])

    def test_fall_and_gone(self):
        reg, imp = cr.compare({"a": 2, "b": 1, "z": 0}, {"a": 1})
        self.assertEqual(reg, [])
        self.assertEqual(imp, [("a", 2, 1), ("b", 1, 0)])


class Check(Workdir):
    def test_pass_at_baseline(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        rc, out, _ = self.run_main("check", j)
        self.assertEqual(rc, 0, out)

    def test_new_lint_fails_and_names_the_location(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(msg("dead_code"), msg("clippy::unwrap_or_default", file="src/x.rs", line=4), FINISHED))
        rc, out, _ = self.run_main("check", j)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL clippy::unwrap_or_default", out)
        self.assertIn("new lint", out)
        self.assertIn("src/x.rs:4:1", out)

    def test_a_new_unsafe_op_in_unsafe_fn_is_named_by_the_lint(self):
        self.baseline({"unsafe_op_in_unsafe_fn": 1})
        j = self.write("c.json", stream(msg("E0133", line=4), msg("E0133", line=9), FINISHED))
        rc, out, _ = self.run_main("check", j)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL unsafe_op_in_unsafe_fn: 2 warning(s), rose from 1", out)
        self.assertNotIn("E0133", out.split("FAIL", 1)[1].splitlines()[0])

    def test_rise_fails(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(msg("dead_code", line=1), msg("dead_code", line=2), FINISHED))
        rc, out, _ = self.run_main("check", j)
        self.assertEqual(rc, 1)
        self.assertIn("rose from 1", out)

    def test_fall_fails_with_the_command_that_lowers_the_baseline(self):
        self.baseline({"dead_code": 3, "clippy::needless_return": 1})
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        rc, out, _ = self.run_main("check", "--clippy-version", "clippy 0.1.100 (abc 2026-11-25)", j)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL dead_code fell from 3 to 1", out)
        self.assertIn("FAIL clippy::needless_return fell from 1 to 0", out)
        self.assertIn("python3 ci/clippy_ratchet.py update --clippy-version 'clippy 0.1.100 (abc 2026-11-25)' " + j, out)
        with open(os.path.join(self.dir, cr.DEFAULT_RECORD)) as fh:
            self.assertEqual(json.load(fh)["lints"], {"dead_code": 1})
        # The printed command makes the next check pass.
        self.assertEqual(self.run_main("update", "--clippy-version", "clippy 0.1.100 (abc 2026-11-25)", j)[0], 0)
        self.assertEqual(self.run_main("check", j)[0], 0)

    def test_fall_and_rise_together_fail(self):
        self.baseline({"dead_code": 2})
        j = self.write("c.json", stream(msg("dead_code"), msg("clippy::needless_return"), FINISHED))
        rc, out, _ = self.run_main("check", j)
        self.assertEqual(rc, 1)
        self.assertIn("new lint", out)
        self.assertIn("fell from 2 to 1", out)

    def test_update_command_names_another_baseline(self):
        self.write("other/base.json", json.dumps(cr.baseline_doc({"dead_code": 2}, "")))
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        rc, out, _ = self.run_main("check", "--baseline", "other/base.json", j)
        self.assertEqual(rc, 1)
        self.assertIn("update --baseline other/base.json " + j, out)

    def test_several_passes_are_counted_together(self):
        self.baseline({"dead_code": 2})
        a = self.write("dev.json", stream(msg("dead_code", file="src/debug.rs"), FINISHED))
        b = self.write("rel.json", stream(msg("dead_code", file="src/release.rs"), FINISHED))
        rc, out, _ = self.run_main("check", a, b)
        self.assertEqual(rc, 0, out)

    def test_compile_failure_exits_2_and_prints_the_errors(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(
            msg("E0308", level="error", text="mismatched types", file="src/a.rs", line=3),
            msg("E0425", level="error", text="cannot find value `x`", file="src/b.rs", line=9),
            FAILED))
        old = os.environ.pop("GITHUB_ACTIONS", None)
        try:
            rc, out, err = self.run_main("check", j)
        finally:
            if old is not None:
                os.environ["GITHUB_ACTIONS"] = old
        self.assertEqual(rc, 2)
        self.assertIn("did not compile", err)
        # rustc's own rendering of every error reaches the log.
        self.assertIn("error: mismatched types", out)
        self.assertIn("error: cannot find value `x`", out)
        self.assertNotIn("::error", out)

    def test_compile_errors_are_annotations_under_actions(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(msg("E0308", level="error", text="mismatched\ntypes 100%", file="src/a.rs", line=3, col=7), FAILED))
        old = os.environ.get("GITHUB_ACTIONS")
        os.environ["GITHUB_ACTIONS"] = "true"
        try:
            rc, out, _ = self.run_main("check", j)
        finally:
            if old is None:
                del os.environ["GITHUB_ACTIONS"]
            else:
                os.environ["GITHUB_ACTIONS"] = old
        self.assertEqual(rc, 2)
        self.assertIn("::error file=src/a.rs,line=3,col=7,title=error[E0308]::mismatched%0Atypes 100%25", out)

    def test_cargo_killed_before_the_end_exits_2(self):
        self.baseline({"dead_code": 1})
        j = self.write("c.json", stream(msg("dead_code")))
        rc, _, err = self.run_main("check", j)
        self.assertEqual(rc, 2)
        self.assertIn("build-finished", err)

    def test_missing_baseline_is_an_error_with_the_command(self):
        j = self.write("c.json", stream(msg("dead_code"), msg("clippy::needless_return"), FINISHED))
        rc, _, err = self.run_main("check", "--clippy-version", "clippy 0.1.100", j)
        self.assertEqual(rc, 2)
        self.assertIn("no ci/clippy_baseline.json", err)
        self.assertIn("python3 ci/clippy_ratchet.py update --clippy-version 'clippy 0.1.100' " + j, err)
        with open(os.path.join(self.dir, cr.DEFAULT_RECORD)) as fh:
            doc = json.load(fh)
        self.assertEqual(doc["lints"], {"clippy::needless_return": 1, "dead_code": 1})
        self.assertEqual(doc["total"], 2)
        self.assertEqual(doc["clippy"], "clippy 0.1.100")
        # The counts file is a valid baseline: the same run passes against it.
        os.makedirs("ci", exist_ok=True)
        os.replace(cr.DEFAULT_RECORD, cr.DEFAULT_BASELINE)
        self.assertEqual(self.run_main("check", j)[0], 0)

    def test_version_change_is_a_note(self):
        self.baseline({"dead_code": 1}, clippy="clippy 0.1.99")
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        rc, out, _ = self.run_main("check", "--clippy-version", "clippy 0.1.100", j)
        self.assertEqual(rc, 0)
        self.assertIn("note:", out)

    def test_malformed_baseline(self):
        self.write("ci/clippy_baseline.json", json.dumps({"lints": []}))
        j = self.write("c.json", stream(FINISHED))
        self.assertEqual(self.run_main("check", j)[0], 2)

    def test_update_rewrites(self):
        self.baseline({"dead_code": 5})
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        self.assertEqual(self.run_main("update", j)[0], 0)
        with open(cr.DEFAULT_BASELINE) as fh:
            self.assertEqual(json.load(fh)["lints"], {"dead_code": 1})

    def test_counts(self):
        j = self.write("c.json", stream(msg("dead_code"), FINISHED))
        rc, out, _ = self.run_main("counts", j)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {"dead_code": 1})


if __name__ == "__main__":
    unittest.main()
