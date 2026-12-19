#!/usr/bin/env bash
# Offline checks of upload.sh against a mock of GitHub's OIDC endpoint, Opteryx's token exchange
# and the Upload API (tests/mock_opteryx.py). Every path must exit 0, and every failure must say
# so in an annotation, in the summary and as saved=false.
#
# Adapted from Optyk Fides' tests/save.sh (mabel-dev/optyk-fides).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/.."
tmp="$(mktemp -d)"; trap 'kill "${mock:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT
port=$((20000 + RANDOM % 20000))
samples="$here/samples"
rows=6   # 2 Bandit results, 1 empty Bandit run, 3 Semgrep results

# Run upload.sh against the mock refusing $1, with the SARIF in $2 (default: every sample).
run() {
  : > "$tmp/log"; : > "$tmp/summary"; : > "$tmp/outputs"
  python3 "$here/mock_opteryx.py" "$port" "$1" "$tmp/log" & mock=$!
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
  env -i PATH="$PATH" HOME="$HOME" RUNNER_TEMP="$tmp/runner" \
    OPTYK_SARIF="${2-$samples}" OPTYK_SAVE_TO="${SAVE_TO:-acme.security.findings}" \
    OPTYK_SAVE_AS="${SAVE_AS:-}" OPTYK_CATEGORY="${CATEGORY:-}" \
    OPTYK_SOURCE_ROOT=/home/runner/work/demo/demo \
    OPTYK_UPLOAD_URL="http://127.0.0.1:$port" OPTYK_TOKEN_URL="http://127.0.0.1:$port/token" \
    ACTIONS_ID_TOKEN_REQUEST_URL="${OIDC_URL-http://127.0.0.1:$port/oidc?api-version=2.0}" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-token \
    GITHUB_STEP_SUMMARY="$tmp/summary" GITHUB_OUTPUT="$tmp/outputs" GITHUB_WORKSPACE="$root" \
    GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1 GITHUB_SHA=abc \
    bash "$root/upload.sh" > "$tmp/stdout" 2>&1 || { echo "upload.sh exited non-zero ($1)"; cat "$tmp/stdout"; exit 1; }
  kill "$mock"; wait "$mock" 2>/dev/null || true
}
calls() { jq -r .call "$tmp/log" | paste -sd, -; }
expect_saved() { grep -qx "saved=$1" "$tmp/outputs" || { echo "$2: outputs: $(cat "$tmp/outputs")"; cat "$tmp/stdout"; exit 1; }; }
expect_said() {
  grep -q "::warning title=Optyk SARIF: not saved::Not saved to acme.security.findings: .*$1" "$tmp/stdout" \
    || { echo "$2: no warning matching '$1'"; cat "$tmp/stdout"; exit 1; }
  grep -q "Not saved to \`acme.security.findings\`:.*$1" "$tmp/summary" || { echo "$2: summary"; cat "$tmp/summary"; exit 1; }
}

# The whole flow: OIDC token, exchange, a declared contract appending to the named dataset,
# the rows as one NDJSON file, an idempotent commit.
CATEGORY=ci run none
[ "$(calls)" = "oidc,token,negotiate,data,commit" ] || { echo "happy path calls: $(calls)"; cat "$tmp/stdout"; exit 1; }
expect_saved true "happy path"
grep -qx "rows=$rows" "$tmp/outputs" || { echo "rows output: $(cat "$tmp/outputs")"; exit 1; }
jq -e 'select(.call == "oidc") | .audience == "https://authenticate.opteryx.app"' "$tmp/log" > /dev/null
jq -e 'select(.call == "token") | .grant_type == "urn:ietf:params:oauth:grant-type:token-exchange" and .client_id == null' "$tmp/log" > /dev/null
jq -e --slurpfile cols "$root/record-schema.json" --argjson rows "$rows" 'select(.call == "negotiate")
  | .contract == {target: {workspace: "acme", collection: "security", dataset: "findings"},
                  schema: {mode: "declared", columns: $cols[0]}, on_conflict: "append"}
    and .sample_name == "rows.ndjson" and .sample_lines == $rows' "$tmp/log" > /dev/null \
  || { echo "negotiate request:"; grep negotiate "$tmp/log"; exit 1; }
jq -e --argjson rows "$rows" 'select(.call == "data") | .lines == $rows and .file_name == "rows.ndjson"
  and .first.category == "ci" and .first.repository == "o/r"' "$tmp/log" > /dev/null \
  || { echo "data request:"; grep '"data"' "$tmp/log"; exit 1; }
jq -e 'select(.call == "commit") | (.idempotency_key | startswith("optyk-sarif-"))
  and (.body.message | contains("Bandit, Semgrep OSS") and contains("actions/runs/42"))' "$tmp/log" > /dev/null \
  || { echo "commit request:"; grep commit "$tmp/log"; exit 1; }
grep -q "saved $rows row(s) to acme.security.findings (snapshot snap-1)" "$tmp/summary"
grep -q "semgrep.sarif: Semgrep OSS, 1 error, 2 warning" "$tmp/summary"
grep -q "::add-mask::opteryx-jwt" "$tmp/stdout"
SAVE_AS=acme_ci run none; expect_saved true "save-as"
jq -e 'select(.call == "token") | .client_id == "acme_ci"' "$tmp/log" > /dev/null

# Several paths, one per line, with blank lines and padding.
run none "$(printf '  %s\n\n%s  \n' "$samples/bandit.sarif" "$samples/semgrep.sarif")"
expect_saved true "two files"; grep -qx "rows=5" "$tmp/outputs"

# Each failure: exit 0, saved=false, the reason in the annotation and summary.
run token;     expect_saved false token;     expect_said "Opteryx refused this workflow's OIDC token (authentication failed)" token
run oidc;      expect_saved false oidc;      expect_said "GitHub would not issue an OIDC token" oidc
run negotiate; expect_saved false negotiate; expect_said "refused the contract: you may not create acme.security.findings" negotiate
run blocking;  expect_saved false blocking;  expect_said "would not take these columns: extra: 'extra' is not declared" blocking
[ "$(calls)" = "oidc,token,negotiate,abandon" ] || { echo "blocking calls: $(calls)"; exit 1; }
run data;      expect_saved false data;      expect_said "refused the rows: uploaded_at row 0 is not a TIMESTAMP" data
[ "$(calls)" = "oidc,token,negotiate,data,abandon" ] || { echo "data calls: $(calls)"; exit 1; }
run commit;    expect_saved false commit;    expect_said "would not commit the rows: catalog unavailable" commit
run short;     expect_saved false short;     expect_said "the commit reports $((rows - 1)) rows written, not $rows" short

# Bad SARIF, no SARIF, no OIDC permission, a malformed destination: refused before any request.
printf '{not json' > "$tmp/bad.sarif"
run none "$tmp/bad.sarif";       expect_saved false bad-json;  expect_said "the SARIF could not be read: .*is not JSON" bad-json
[ ! -s "$tmp/log" ] || { echo "bad SARIF still made requests: $(calls)"; exit 1; }
run none "$tmp/missing.sarif";   expect_saved false missing;   expect_said "missing.sarif does not exist" missing
run none "";                     expect_saved false none;      expect_said "no sarif-file was given" none
OIDC_URL="" run none;            expect_saved false no-oidc;   expect_said "permissions: id-token: write" no-oidc
SAVE_TO=acme.findings run none || true
grep -qx "saved=false" "$tmp/outputs" && grep -q "save-to must be WORKSPACE.COLLECTION.DATASET" "$tmp/stdout"
[ ! -s "$tmp/log" ] || { echo "malformed save-to still made requests: $(calls)"; exit 1; }

echo "optyk-sarif upload: ok ($rows rows)"
