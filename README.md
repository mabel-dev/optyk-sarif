# Optyk SARIF Upload

_Save any scanner's results to Opteryx, one row per finding_

A GitHub Action that reads [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
files and appends them to an [Opteryx](https://opteryx.app) dataset. Semgrep, Bandit, CodeQL,
Trivy, Checkov, gitleaks, ESLint: if it writes SARIF 2.1.0, it can be saved. Nothing in the action
knows which scanner wrote the file.

~~~yaml
      - uses: mabel-dev/optyk-sarif@v1
        with:
          sarif-file: semgrep.sarif
          save-to: acme.security.findings
~~~

No token, no stored secret: it signs in with the job's GitHub OIDC token.

## Semgrep and Bandit

Run the scanners however you already do, write SARIF, and upload it. The upload step uses
`!cancelled()` so a scan that finds something, and fails its own step, is saved too.

~~~yaml
name: Security

on: [push, pull_request]

jobs:
  semgrep:
    runs-on: ubuntu-latest
    container: semgrep/semgrep
    permissions:
      contents: read
      id-token: write    # to sign in to Opteryx
    steps:
      - uses: actions/checkout@v7
      - run: semgrep scan --config auto --sarif --output semgrep.sarif
      - if: ${{ !cancelled() }}
        uses: mabel-dev/optyk-sarif@v1
        with:
          sarif-file: semgrep.sarif
          save-to: acme.security.findings
          category: semgrep

  bandit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: '3.13'
      - run: pip install "bandit[sarif]"
      - run: bandit -r . -f sarif -o bandit.sarif
      - if: ${{ !cancelled() }}
        uses: mabel-dev/optyk-sarif@v1
        with:
          sarif-file: bandit.sarif
          save-to: acme.security.findings
          category: bandit
~~~

Both scanners can share a dataset, as here: every row says which tool and category it came from.
`sarif-file` also takes a directory, searched for `*.sarif`, or several paths one per line, so
a job that runs both scanners can upload them in one step.

## Inputs and outputs

| Input | | |
| --- | --- | --- |
| `sarif-file` | required | a SARIF file or a directory of them; several, one per line |
| `save-to` | required | `WORKSPACE.COLLECTION.DATASET` |
| `save-as` | | the Opteryx client to save as; set it when your organization is bound as a whole |
| `category` | | a label saved with every row, such as `semgrep-ci` |
| `source-root` | | absolute paths are saved relative to this; defaults to `GITHUB_WORKSPACE` |
| `fail-on-error` | `false` | fail the step when the rows were not saved |

| Output | |
| --- | --- |
| `saved` | `true` if the rows were committed, `false` if not (the job summary says why) |
| `rows` | how many rows the SARIF produced |

## Setting up Opteryx

Set up once:

1. Pick or create the Opteryx client that writes the rows, such as a service account.
2. Grant it permission to create or write the dataset. The collection (`acme.security` above)
   must already exist: an upload creates datasets, not collections.
3. Register your repository against that client as a federated credential, with provider
   `github`, the repository's numeric id and, since it grants write, `job_workflow_ref` pinned to
   the workflow file and branch. See
   [credential-less authentication](https://docs.opteryx.app/docs/guides/oidc-authentication).
4. Give the job `permissions: id-token: write`.

**A failed upload doesn't fail the job** unless you set `fail-on-error: true`. Without it, if the
upload fails (no OIDC permission, no binding, no grant, unreadable SARIF, the service down), the
step passes, a warning annotation and the job summary say why, and `saved` is `false`.

## The rows

One row per result. A run with no results is still one row, with the result columns empty, so
every scan leaves a record and "no findings" can be told apart from "never ran". The dataset is
created on the first upload and appended to after that, with the columns declared in
[`record-schema.json`](record-schema.json):

| Column | Type | |
| --- | --- | --- |
| `uploaded_at` | TIMESTAMP | when this action ran (UTC) |
| `scanned_at` | TIMESTAMP | when the scanner says it ran, if its SARIF says |
| `repository`, `commit_sha`, `ref`, `workflow` | VARCHAR | the run's GitHub context |
| `run_id`, `run_attempt` | INT64 | the run's GitHub context |
| `category` | VARCHAR | the `category` input |
| `sarif_file` | VARCHAR | which file the row came from |
| `tool_name`, `tool_version` | VARCHAR | the scanner, from the SARIF's driver |
| `finding_id` | VARCHAR | stays the same while the same finding stays in the same file |
| `rule_id`, `rule_name`, `rule_description`, `help_uri` | VARCHAR | the rule that fired |
| `level` | VARCHAR | `error`, `warning`, `note` or `none`, resolved as SARIF says: the result's, else the rule's default, else `warning` |
| `kind` | VARCHAR | `fail` for an ordinary finding; `pass`, `review`, `open` and the rest as SARIF defines them |
| `security_severity` | DOUBLE | the rule's `security-severity`, 0 to 10, where the scanner gives one |
| `precision` | VARCHAR | the rule's `precision`, where the scanner gives one |
| `cwe` | ARRAY&lt;VARCHAR&gt; | CWE ids from the rule's tags and properties, as `CWE-89` |
| `tags` | ARRAY&lt;VARCHAR&gt; | the rule's and result's tags |
| `message` | VARCHAR | the result's message |
| `file` | VARCHAR | the file, relative to the repository |
| `line_number`, `column_number`, `end_line_number`, `end_column_number` | INT64 | where it is |
| `suppressed`, `suppression_kind` | BOOLEAN, VARCHAR | whether the scanner says it was suppressed (such as Semgrep's `nosemgrep`), and how |
| `baseline_state` | VARCHAR | `new`, `unchanged` and so on, if the scanner compared with a baseline |
| `properties` | VARCHAR | the result's own properties, as JSON: Bandit's `issue_severity` and `issue_confidence`, for one |

Each of these comes from SARIF fields any scanner can fill in, or from the conventions GitHub code
scanning reads (`security-severity` and `precision` in a rule's properties, CWE ids in its tags).
A scanner that leaves one out leaves that column empty.

**No code.** The flagged line, which SARIF carries as a snippet, is never saved: a table is kept
longer and read more widely than a build log, and a line flagged for a hard-coded password holds
the password. For the same reason, quoted values in the message of a rule about credentials are
masked, because some scanners quote what they found: Bandit's
`Possible hardcoded password: 'hunter2'` is saved as `Possible hardcoded password: '<redacted, 7 chars>'`.

**`finding_id`** is the scanner's own fingerprint when it gives a usable one. Otherwise it is
built from the tool, rule, file and a hash of the flagged code, never the line number, so a
finding keeps its id when the code above it moves.

## Querying

~~~sql
-- What each scanner found on one commit, by severity
SELECT tool_name, level, COUNT(*) AS findings
  FROM acme.security.findings
 WHERE commit_sha = 'abc123'
   AND rule_id IS NOT NULL
   AND NOT suppressed
 GROUP BY tool_name, level

-- Injection findings from any scanner, wherever they were reported
SELECT repository, tool_name, rule_id, file, line_number, uploaded_at
  FROM acme.security.findings
 WHERE cwe @> ['CWE-78', 'CWE-89']
 ORDER BY uploaded_at DESC
~~~

## Tests

~~~bash
python3 -m unittest discover -s tests -v
bash tests/upload.sh
~~~

The upload tests run against a local mock of GitHub's OIDC endpoint, the token exchange and the
Upload API; nothing leaves the machine.

## License

[Apache 2.0](LICENSE)
