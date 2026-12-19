"""sarif_rows.py against SARIF shaped like Semgrep's and Bandit's, and the edges of the format."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sarif_rows  # noqa: E402

SAMPLES = HERE / "samples"
GITHUB = {
    "GITHUB_REPOSITORY": "acme/app",
    "GITHUB_SHA": "abc123",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW": "Security",
    "GITHUB_RUN_ID": "42",
    "GITHUB_RUN_ATTEMPT": "1",
}


def convert(*paths, **kwargs):
    kwargs.setdefault("source_root", "/home/runner/work/demo/demo")
    with mock.patch.dict(os.environ, GITHUB, clear=False):
        rows, _ = sarif_rows.convert([str(p) for p in paths], **kwargs)
    return rows


def sarif(results, rules=None, **run):
    document = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Scanner", "rules": rules or []}}, "results": results, **run}],
    }
    handle = tempfile.NamedTemporaryFile("w", suffix=".sarif", delete=False)
    json.dump(document, handle)
    handle.close()
    return handle.name


class Columns(unittest.TestCase):
    def test_every_row_has_exactly_the_declared_columns(self):
        names = sarif_rows.columns()
        for row in convert(SAMPLES):
            self.assertEqual(list(row), names)

    def test_the_github_context_is_on_every_row(self):
        for row in convert(SAMPLES):
            self.assertEqual(row["repository"], "acme/app")
            self.assertEqual(row["run_id"], 42)
            self.assertRegex(row["uploaded_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_category_is_saved(self):
        self.assertEqual({r["category"] for r in convert(SAMPLES, category="nightly")}, {"nightly"})


class Semgrep(unittest.TestCase):
    def setUp(self):
        self.rows = convert(SAMPLES / "semgrep.sarif")

    def test_one_row_per_result(self):
        self.assertEqual(len(self.rows), 3)
        self.assertEqual({r["tool_name"] for r in self.rows}, {"Semgrep OSS"})
        self.assertEqual({r["tool_version"] for r in self.rows}, {"1.98.0"})

    def test_rule_details(self):
        sql = self.rows[0]
        self.assertEqual(sql["rule_id"], "python.lang.security.audit.formatted-sql-query.formatted-sql-query")
        self.assertEqual(sql["level"], "error")  # the rule's default level: the result sets none
        self.assertEqual(sql["security_severity"], 7.5)
        self.assertEqual(sql["precision"], "very-high")
        self.assertEqual(sql["cwe"], ["CWE-89"])
        self.assertIn("OWASP-A03:2021 - Injection", sql["tags"])
        # Semgrep's short description only repeats the id; the full one says something.
        self.assertEqual(sql["rule_description"], "Detected SQL statement that is tainted by a user-controlled variable.")
        self.assertTrue(sql["help_uri"].startswith("https://semgrep.dev/r/"))

    def test_location(self):
        sql = self.rows[0]
        self.assertEqual((sql["file"], sql["line_number"], sql["column_number"]), ("app/db.py", 14, 5))
        self.assertEqual((sql["end_line_number"], sql["end_column_number"]), (14, 52))

    def test_suppressed_in_source(self):
        self.assertEqual([r["suppressed"] for r in self.rows], [False, False, True])
        self.assertEqual(self.rows[2]["suppression_kind"], "inSource")

    def test_no_snippet_anywhere(self):
        blob = json.dumps(self.rows)
        self.assertNotIn("cursor.execute", blob)
        self.assertNotIn("shell=True)", blob)

    def test_requires_login_is_not_a_fingerprint(self):
        # Both subprocess results carry the fingerprint "requires login". They are different
        # findings, and each keeps its id when the code above it moves.
        ids = [r["finding_id"] for r in self.rows]
        self.assertEqual(len(set(ids)), 3)
        moved = json.loads((SAMPLES / "semgrep.sarif").read_text())
        for result in moved["runs"][0]["results"]:
            region = result["locations"][0]["physicalLocation"]["region"]
            region["startLine"] += 10
            region["endLine"] += 10
        path = sarif([], [])
        Path(path).write_text(json.dumps(moved))
        self.assertEqual([r["finding_id"] for r in convert(path)], ids)


class Bandit(unittest.TestCase):
    def setUp(self):
        self.rows = convert(SAMPLES / "bandit.sarif")

    def test_rules_by_index(self):
        self.assertEqual([r["rule_id"] for r in self.rows], ["B602", "B105"])
        self.assertEqual(self.rows[0]["rule_name"], "subprocess_popen_with_shell_equals_true")
        self.assertEqual([r["level"] for r in self.rows], ["error", "note"])

    def test_cwe_from_codeql_style_tags(self):
        self.assertEqual([r["cwe"] for r in self.rows], [["CWE-78"], ["CWE-259"]])

    def test_absolute_and_dotted_paths_become_repository_relative(self):
        self.assertEqual([r["file"] for r in self.rows], ["app.py", "app.py"])

    def test_scan_time_from_the_invocation(self):
        self.assertEqual({r["scanned_at"] for r in self.rows}, {"2026-12-19T09:30:12Z"})

    def test_result_properties_kept_as_json(self):
        self.assertEqual(json.loads(self.rows[0]["properties"]),
                         {"issue_confidence": "HIGH", "issue_severity": "HIGH"})

    def test_a_quoted_password_in_the_message_is_masked(self):
        self.assertEqual(self.rows[1]["message"], "Possible hardcoded password: '<redacted, 14 chars>'")
        self.assertNotIn("hunter2", json.dumps(self.rows))

    def test_other_messages_are_left_alone(self):
        self.assertEqual(self.rows[0]["message"], "subprocess call with shell=True identified, security issue.")


class Format(unittest.TestCase):
    def test_a_run_with_no_results_is_one_row(self):
        rows = convert(SAMPLES / "empty.sarif")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["tool_name"], "Bandit")
        self.assertIsNone(rows[0]["finding_id"])
        self.assertIsNone(rows[0]["level"])

    def test_a_directory_is_searched(self):
        self.assertEqual(len(convert(SAMPLES)), 6)

    def test_level_defaults(self):
        path = sarif(
            [{"ruleId": "a", "message": {"text": "x"}},
             {"ruleId": "b", "message": {"text": "x"}, "kind": "pass"},
             {"ruleId": "c", "message": {"text": "x"}, "level": "note"}],
            [{"id": "c", "defaultConfiguration": {"level": "error"}}],
        )
        self.assertEqual([r["level"] for r in convert(path)], ["warning", "none", "note"])
        self.assertEqual([r["kind"] for r in convert(path)], ["fail", "pass", "fail"])

    def test_message_strings_and_arguments(self):
        path = sarif([{"ruleId": "r", "message": {"id": "default", "arguments": ["eval", "3"]}}],
                     [{"id": "r", "messageStrings": {"default": {"text": "Call to {0} on line {1}"}}}])
        self.assertEqual(convert(path)[0]["message"], "Call to eval on line 3")

    def test_uri_base_ids_and_file_uris(self):
        location = {"artifactLocation": {"uri": "src/x.py", "uriBaseId": "ROOT"}, "region": {"startLine": 1}}
        path = sarif([{"ruleId": "r", "message": {"text": "x"}, "locations": [{"physicalLocation": location}]}],
                     originalUriBaseIds={"ROOT": {"uri": "file:///home/runner/work/demo/demo/"}})
        self.assertEqual(convert(path)[0]["file"], "src/x.py")

    def test_percent_encoded_uris(self):
        location = {"artifactLocation": {"uri": "my%20dir/x.py"}}
        path = sarif([{"ruleId": "r", "message": {"text": "x"}, "locations": [{"physicalLocation": location}]}])
        self.assertEqual(convert(path)[0]["file"], "my dir/x.py")

    def test_rules_in_an_extension(self):
        path = sarif([{"message": {"text": "x"}, "rule": {"id": "E1", "index": 0, "toolComponent": {"index": 0}}}])
        document = json.loads(Path(path).read_text())
        document["runs"][0]["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "E1", "name": "ext-rule"}]}]
        Path(path).write_text(json.dumps(document))
        row = convert(path)[0]
        self.assertEqual((row["rule_id"], row["rule_name"]), ("E1", "ext-rule"))

    def test_rejected_suppressions_do_not_suppress(self):
        path = sarif([{"ruleId": "r", "message": {"text": "x"}, "suppressions": [{"kind": "external", "status": "rejected"}]}])
        self.assertFalse(convert(path)[0]["suppressed"])

    def test_numeric_and_property_cwes(self):
        path = sarif([{"ruleId": "r", "message": {"text": "x"}}],
                     [{"id": "r", "properties": {"cwe": ["CWE-22", "79"], "tags": ["cwe-022"]}}])
        self.assertEqual(convert(path)[0]["cwe"], ["CWE-22", "CWE-79"])

    def test_unreadable_files_are_refused_with_a_reason(self):
        bad = tempfile.NamedTemporaryFile("w", suffix=".sarif", delete=False)
        bad.write("{not json")
        bad.close()
        with self.assertRaisesRegex(sarif_rows.SarifError, "is not JSON"):
            convert(bad.name)
        with self.assertRaisesRegex(sarif_rows.SarifError, "does not exist"):
            convert("/nonexistent.sarif")
        with self.assertRaisesRegex(sarif_rows.SarifError, "no runs"):
            Path(bad.name).write_text('{"version": "2.1.0"}')
            convert(bad.name)
        with self.assertRaisesRegex(sarif_rows.SarifError, "only 2.x"):
            Path(bad.name).write_text('{"version": "1.0.0", "runs": []}')
            convert(bad.name)

    def test_cli_writes_ndjson(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "rows.ndjson")
            self.assertEqual(sarif_rows.main(["--out", out, str(SAMPLES)]), 0)
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(len(handle.readlines()), 6)
            self.assertEqual(sarif_rows.main(["--out", out, "/nonexistent"]), 2)


if __name__ == "__main__":
    unittest.main()
