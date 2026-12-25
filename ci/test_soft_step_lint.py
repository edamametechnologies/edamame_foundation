#!/usr/bin/env python3
"""Tests of ci/soft_step_lint.py: python3 -m unittest discover -s ci -p 'test_*.py'"""

import contextlib
import io
import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soft_step_lint as lint  # noqa: E402


def run(yaml_text, name="wf.yml"):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        with open(path, "w") as fh:
            fh.write(textwrap.dedent(yaml_text))
        return lint.lint_file(path)


def violations(yaml_text, name="wf.yml"):
    return [(r["violation"], r["step"]) for r in run(yaml_text, name) if r["violation"]]


HEAD = """\
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
"""


class Comment(unittest.TestCase):
    def test_unexplained_soft_step(self):
        v = violations(HEAD + """\
      - name: Upload logs
        continue-on-error: true
        run: echo hi
""")
        self.assertEqual(v, [("V1", "Upload logs")])

    def test_comment_above(self):
        self.assertEqual(violations(HEAD + """\
      - name: Upload logs
        # soft: diagnostic, evidence upload
        continue-on-error: true
        run: echo hi
"""), [])

    def test_trailing_comment(self):
        self.assertEqual(violations(HEAD + """\
      - name: Upload logs
        continue-on-error: true  # soft: diagnostic, evidence upload
        run: echo hi
"""), [])

    def test_comment_two_lines_above_does_not_count(self):
        v = violations(HEAD + """\
      - name: Upload logs
        # soft: diagnostic, evidence upload
        if: always()
        continue-on-error: true
        run: echo hi
""")
        self.assertEqual(v, [("V1", "Upload logs")])

    def test_false_is_not_soft(self):
        self.assertEqual(run(HEAD + """\
      - name: Fail job
        continue-on-error: false
        run: exit 1
"""), [])

    def test_expression_is_soft(self):
        v = violations(HEAD + """\
      - name: Upload logs
        continue-on-error: ${{ matrix.experimental }}
        run: echo hi
""")
        self.assertEqual(v, [("V1", "Upload logs")])

    def test_unknown_class_and_empty_reason(self):
        v = violations(HEAD + """\
      - name: Upload logs
        # soft: optional, because
        continue-on-error: true
        run: echo hi
      - name: Upload more logs
        # soft: diagnostic,
        continue-on-error: true
        run: echo hi
""")
        self.assertEqual(v, [("V2", "Upload logs"), ("V2", "Upload more logs")])


class Judged(unittest.TestCase):
    def test_reader_in_if(self):
        recs = run(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, the fail step below
        continue-on-error: true
        run: cargo test
      - name: Dump logs
        if: always()
        run: cat log
      - name: Fail job if tests failed
        if: ${{ !cancelled() && steps.tests.outcome != 'success' }}
        run: |
          echo failed
          exit 1
""")
        self.assertEqual([r["violation"] for r in recs], [None])
        self.assertIn("Fail job if tests failed", recs[0]["detail"])

    def test_reader_through_outputs_chain(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run cypress
        id: cypress1
        # soft: judged-elsewhere, final status then the fail step
        continue-on-error: true
        uses: cypress-io/github-action@v6
      - name: Determine final status
        id: final-status
        run: |
          if [ "${{ steps.cypress1.outcome }}" = "success" ]; then echo "status=success" >> "$GITHUB_OUTPUT"; fi
      - name: Fail the job
        if: steps.final-status.outputs.status != 'success'
        run: exit 1
"""), [])

    def test_no_reader(self):
        v = violations(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, someone reads it
        continue-on-error: true
        run: cargo test
      - name: Summary
        if: always()
        run: echo "${{ steps.tests.outcome }}"
""")
        self.assertEqual(v, [("V3", "Run tests")])

    def test_reader_before_the_step_does_not_count(self):
        v = violations(HEAD + """\
      - name: Fail early
        if: steps.tests.outcome == 'failure'
        run: exit 1
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, nobody after
        continue-on-error: true
        run: cargo test
""")
        self.assertEqual(v, [("V3", "Run tests")])

    def test_a_step_gated_on_success_is_not_the_reader(self):
        v = violations(HEAD + """\
      - name: Startup test
        id: startup_test
        # soft: judged-elsewhere, the suite below
        continue-on-error: true
        run: flutter test --plain-name "App startup"
      - name: Tests
        if: steps.startup_test.outcome == 'success'
        run: |
          flutter test || exit 1
""")
        self.assertEqual(v, [("V3", "Startup test")])

    def test_env_reference_is_a_reader(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run E2E
        id: e2e
        # soft: judged-elsewhere, the result step
        continue-on-error: true
        run: npm test && echo "ok=true" >> "$GITHUB_OUTPUT"
      - name: Success or error
        env:
          OK: ${{ steps.e2e.outputs.ok }}
        run: |
          [ "$OK" = "true" ] || exit 1
"""), [])

    def test_no_id(self):
        v = violations(HEAD + """\
      - name: Run tests
        # soft: judged-elsewhere, the fail step
        continue-on-error: true
        run: cargo test
      - name: Fail
        if: failure()
        run: exit 1
""")
        self.assertEqual(v, [("V3", "Run tests")])

    def test_comment_mentioning_the_id_is_not_a_reader(self):
        v = violations(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, the fail step
        continue-on-error: true
        run: cargo test
      - name: Fail
        # reads steps.tests.outcome
        run: exit 1
""")
        self.assertEqual(v, [("V3", "Run tests")])

    def test_cross_job_reader(self):
        doc = """\
on: push
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - name: Run divergence suite
        id: divergence
        # soft: judged-elsewhere, job:security-report fails on a failed or absent row
        continue-on-error: true
        run: bash tests/security/run.sh
  security-report:
    needs: [setup, security]
    runs-on: ubuntu-latest
    steps:
      - run: python3 check_gate.py
"""
        self.assertEqual(violations(doc), [])
        self.assertEqual(violations(doc.replace("needs: [setup, security]", "needs: [setup]")), [("V3", "Run divergence suite")])
        self.assertEqual(violations(doc.replace("job:security-report", "job:nope")), [("V3", "Run divergence suite")])

    def test_cross_job_reader_block_needs(self):
        self.assertEqual(violations("""\
on: push
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - name: Run suite
        # soft: judged-elsewhere, job:report reads it
        continue-on-error: true
        run: bash tests/run.sh
  report:
    needs:
      - security
    runs-on: ubuntu-latest
    steps:
      - run: python3 ci/check_report.py
"""), [])

    def test_a_job_that_cannot_fail_is_no_reader(self):
        doc = """\
on: push
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - name: Run suite
        # soft: judged-elsewhere, job:notify reads it
        continue-on-error: true
        run: bash tests/run.sh
  notify:
    needs: [security]
    if: failure()
    runs-on: ubuntu-latest
    steps:
      - uses: slackapi/slack-github-action@v1.26.0
"""
        self.assertEqual(violations(doc), [("V3", "Run suite")])
        soft_gate = doc.replace("      - uses: slackapi/slack-github-action@v1.26.0",
                                "      - run: python3 check_gate.py\n        # soft: diagnostic, advisory\n        continue-on-error: true")
        self.assertIn(("V3", "Run suite"), violations(soft_gate))

    def test_a_soft_job_is_no_reader(self):
        self.assertEqual(violations("""\
on: push
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - name: Run suite
        # soft: judged-elsewhere, job:report reads it
        continue-on-error: true
        run: bash tests/run.sh
  report:
    needs: [security]
    runs-on: ubuntu-latest
    strategy:
      matrix:
        x: [1]
    # soft: matrix-experimental, advisory: a trial
    continue-on-error: true
    steps:
      - run: python3 check_gate.py
"""), [("V3", "Run suite")])


class ReaderTightening(unittest.TestCase):
    def test_a_soft_reader_is_no_reader(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, Report results
        continue-on-error: true
        run: cargo test
      - name: Report results
        if: steps.tests.outcome != 'success'
        # soft: diagnostic, best effort
        continue-on-error: true
        run: exit 1
"""), [("V3", "Run tests")])

    def test_a_success_only_step_is_no_reader(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, Next
        continue-on-error: true
        run: cargo test
      - name: Next
        if: steps.tests.outcome == 'success'
        env:
          R: ${{ steps.tests.outcome }}
        run: exit 1
"""), [("V3", "Run tests")])

    def test_a_comment_is_no_reference(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run tests
        id: tests
        # soft: judged-elsewhere, Next
        continue-on-error: true
        run: cargo test
      - name: Next
        if: always()
        env:
          # mirrors steps.tests.outcome
          A: b
        run: |
          # was: [ "${{ steps.tests.outcome }}" = success ]
          exit 1
"""), [("V3", "Run tests")])


    def test_negative_test(self):
        doc = HEAD + """\
      - name: Policy with error
        id: bad
        # soft: judged-elsewhere, negative test (expected to fail): Fail fails the job when it succeeds
        continue-on-error: true
        uses: ./
      - name: Fail
        if: steps.bad.outcome == 'success'
        run: exit 1
"""
        self.assertEqual(violations(doc), [])
        # Without the marker a success-only judge is no judge.
        self.assertEqual(violations(doc.replace("negative test (expected to fail)", "expected to fail")),
                         [("V3", "Policy with error")])
        # A negative test judged on failure only is no judge either.
        self.assertEqual(violations(doc.replace("== 'success'", "!= 'success'")), [("V3", "Policy with error")])


class Unplaced(unittest.TestCase):
    def test_flow_mapping_step(self):
        v = violations(HEAD + """\
      - {name: Run tests, run: cargo test, continue-on-error: true}
""")
        self.assertEqual([x[0] for x in v], ["V6"])

    def test_quoted_key(self):
        v = violations(HEAD + """\
      - name: Run tests
        "continue-on-error": true
        run: cargo test
""")
        self.assertEqual([x[0] for x in v], ["V6"])

    def test_wide_dash(self):
        v = violations(HEAD + """\
      -   name: Run tests
          continue-on-error: true
          run: cargo test
""")
        self.assertEqual([x[0] for x in v], ["V6"])

    def test_text_in_a_script_is_not_a_site(self):
        self.assertEqual(violations(HEAD + """\
      - name: Explain
        run: |
          echo "continue-on-error: true is not used here"
      - uses: actions/github-script@v7
        with:
          script: |
            const s = "continue-on-error: true";
"""), [])

    def test_false_is_not_a_site(self):
        self.assertEqual(violations(HEAD + """\
      - {name: Fine, run: echo, continue-on-error: false}
"""), [])


class GateLike(unittest.TestCase):
    def test_diagnostic_on_a_test_step_is_refused(self):
        v = violations(HEAD + """\
      - name: Run tests
        # soft: diagnostic, flaky
        continue-on-error: true
        run: cargo test
""")
        self.assertEqual(v, [("V4", "Run tests")])

    def test_by_command(self):
        v = violations(HEAD + """\
      - name: Build things
        # soft: diagnostic, flaky
        continue-on-error: true
        run: |
          make build
          flutter test integration_test/main_tests.dart
""")
        self.assertEqual(v, [("V4", "Build things")])

    def test_by_with_input(self):
        v = violations(HEAD + """\
      - name: Posture
        # soft: diagnostic, flaky
        continue-on-error: true
        uses: edamametechnologies/edamame_posture_action@v1
        with:
          dump_sessions_log: true
          exit_on_vulnerability_findings: true
""")
        self.assertEqual(v, [("V4", "Posture")])

    def test_by_with_input_whatever_the_name(self):
        v = violations(HEAD + """\
      - name: Dump EDAMAME Posture sessions
        # soft: diagnostic, evidence
        continue-on-error: true
        uses: edamametechnologies/edamame_posture_action@v1
        with:
          exit_on_vulnerability_findings: true
""")
        self.assertEqual(v, [("V4", "Dump EDAMAME Posture sessions")])

    def test_cleanup_through_a_test_action_is_not_a_gate(self):
        self.assertEqual(violations(HEAD + """\
      - name: Clean up leftover test domain
        # soft: diagnostic, cleanup
        continue-on-error: true
        uses: cypress-io/github-action@v2
        with:
          command: npx cypress run --spec cypress/e2e/00-cleanup.cy.ts
"""), [])

    def test_advisory_decision_is_allowed(self):
        self.assertEqual(violations(HEAD + """\
      - name: Run warm baseline
        # soft: diagnostic, advisory by decision until promoted to gating
        continue-on-error: true
        run: bash tests/security/run_false_positive_baseline.sh
"""), [])

    def test_diagnostic_verbs_are_not_gates(self):
        for name in ("Upload test results", "Dump the test logs", "Download baseline from the last tests run",
                     "Stop posture after auto-whitelist test", "Slack alert on failure"):
            self.assertEqual(violations(HEAD + f"""\
      - name: {name}
        # soft: diagnostic, evidence
        continue-on-error: true
        run: echo hi
"""), [], name)

    def test_matrix_experimental_is_job_level(self):
        v = violations(HEAD + """\
      - name: Upload logs
        # soft: matrix-experimental, new platform
        continue-on-error: true
        run: echo hi
""")
        self.assertEqual(v, [("V5", "Upload logs")])


class Jobs(unittest.TestCase):
    def test_job_level(self):
        v = violations("""\
on: push
jobs:
  build:
    runs-on: ${{ matrix.os }}
    continue-on-error: true
    steps:
      - run: echo
""")
        self.assertEqual(v, [("V1", "build")])
        self.assertEqual(violations("""\
on: push
jobs:
  build:
    strategy:
      matrix:
        os: [ubuntu-latest]
    runs-on: ${{ matrix.os }}
    # soft: matrix-experimental, riscv leg not supported yet
    continue-on-error: ${{ matrix.experimental }}
    steps:
      - run: echo
"""), [])

    def test_matrix_experimental_needs_a_matrix(self):
        self.assertEqual(violations("""\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    # soft: matrix-experimental, riscv leg not supported yet
    continue-on-error: ${{ matrix.experimental }}
    steps:
      - run: echo
"""), [("V5", "build")])

    def test_matrix_experimental_literal_true_needs_advisory(self):
        doc = """\
on: push
jobs:
  build:
    strategy:
      matrix:
        os: [ubuntu-latest]
    runs-on: ${{ matrix.os }}
    # soft: matrix-experimental, sandbox
    continue-on-error: true
    steps:
      - run: echo
"""
        self.assertEqual(violations(doc), [("V5", "build")])
        self.assertEqual(violations(doc.replace("sandbox", "advisory: a sandbox nobody gates on")), [])

    def test_steps_at_parent_indent_and_keys_after_steps(self):
        v = violations("""\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - name: Run tests
      continue-on-error: true
      run: cargo test
    - name: Fine
      run: echo
    outputs:
      a: b
  other:
    runs-on: ubuntu-latest
    steps:
      - name: Upload
        continue-on-error: true
        run: echo
""")
        self.assertEqual(v, [("V1", "Run tests"), ("V1", "Upload")])

    def test_composite_action(self):
        v = violations("""\
name: x
runs:
  using: composite
  steps:
    - name: Gate
      id: gate
      # soft: judged-elsewhere, the fail step
      continue-on-error: true
      shell: bash
      run: check
    - name: Fail on findings
      if: steps.gate.outcome == 'failure'
      shell: bash
      run: exit 1
    - name: Other
      continue-on-error: true
      shell: bash
      run: echo
""", name="action.yml")
        self.assertEqual(v, [("V1", "Other")])

    def test_block_scalars_do_not_hide_keys(self):
        v = violations(HEAD + """\
      - name: Script
        run: |
          echo "continue-on-error: true"
      - name: Upload
        if: >-
          always() &&
          true
        continue-on-error: true
        run: echo
""")
        self.assertEqual(v, [("V1", "Upload")])


class Cli(unittest.TestCase):
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good.yml")
            bad = os.path.join(d, "bad.yml")
            with open(good, "w") as fh:
                fh.write(HEAD + "      - name: Upload\n        # soft: diagnostic, evidence\n        continue-on-error: true\n        run: echo\n")
            with open(bad, "w") as fh:
                fh.write(HEAD + "      - name: Upload\n        continue-on-error: true\n        run: echo\n")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(lint.main(["lint", good]), 0)
                self.assertEqual(lint.main(["lint", good, bad]), 1)
                self.assertEqual(lint.main(["lint", "--list", bad]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(lint.main(["lint", os.path.join(d, "missing.yml")]), 2)


if __name__ == "__main__":
    unittest.main()
