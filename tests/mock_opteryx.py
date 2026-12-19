"""Copied from Optyk Fides (mabel-dev/optyk-fides, tests/mock_opteryx.py), itself from Firebreak.

A stand-in for GitHub's OIDC endpoint, Opteryx's token exchange and the Upload API, for
tests/upload.sh. It speaks only as much of each as upload.sh uses, checks what upload.sh sends,
and logs every request to $MOCK_LOG as one JSON line. Usage: mock_opteryx.py PORT FAIL, where
FAIL names the request to refuse (oidc, token, negotiate, blocking, data, commit, short) or is
"none"."""

import email.parser
import email.policy
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PORT, FAIL = int(sys.argv[1]), sys.argv[2]
LOG = sys.argv[3]
state = {"rows": 0}


def log(entry):
    with open(LOG, "a") as handle:
        handle.write(json.dumps(entry) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/oidc":
            assert self.headers["Authorization"] == "Bearer request-token"
            audience = parse_qs(url.query)["audience"][0]
            log({"call": "oidc", "audience": audience})
            if FAIL == "oidc":
                return self.reply(403, {"message": "no id-token permission"})
            return self.reply(200, {"value": "github-jwt"})
        self.reply(404, {})

    def do_DELETE(self):
        log({"call": "abandon", "path": self.path})
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        url = urlparse(self.path)
        raw = self.body()
        if url.path == "/token":
            form = parse_qs(raw.decode())
            log({"call": "token", "grant_type": form["grant_type"][0],
                 "subject_token": form["subject_token"][0],
                 "client_id": form.get("client_id", [None])[0]})
            if FAIL == "token":
                return self.reply(401, {"detail": "authentication failed"})
            return self.reply(200, {"access_token": "opteryx-jwt", "token_type": "bearer", "expires_in": 300})

        assert self.headers["Authorization"] == "Bearer opteryx-jwt", self.headers["Authorization"]
        if url.path == "/v2/contracts":
            message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
                b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + raw)
            parts = {part.get_param("name", header="content-disposition"): part for part in message.iter_parts()}
            contract = json.loads(parts["contract"].get_content())
            sample = parts["sample"]
            log({"call": "negotiate", "contract": contract,
                 "sample_name": sample.get_filename(), "sample_lines": len(sample.get_payload(decode=True).splitlines())})
            if FAIL == "negotiate":
                return self.reply(403, {"error": {"code": "not_authorized", "message": "you may not create acme.security.findings"}})
            issues = [{"code": "column_undeclared", "column": "extra", "detail": "'extra' is not declared by the target",
                       "severity": "blocking"}] if FAIL == "blocking" else []
            return self.reply(201, {"contract_id": "ct_test", "state": "accepted", "mode": "declared",
                                    "plan": [], "issues": issues})
        if url.path == "/v2/contracts/ct_test/data":
            lines = raw.splitlines()
            log({"call": "data", "file_name": self.headers["x-file-name"], "lines": len(lines),
                 "first": json.loads(lines[0])})
            if FAIL == "data":
                return self.reply(409, {"error": {"code": "value_not_castable", "message": "uploaded_at row 0 is not a TIMESTAMP"}})
            state["rows"] = len(lines)
            return self.reply(200, {"written": [{"source": "record.ndjson", "rows": len(lines)}]})
        if url.path == "/v2/contracts/ct_test/commit":
            log({"call": "commit", "idempotency_key": self.headers["Idempotency-Key"], "body": json.loads(raw)})
            if FAIL == "commit":
                return self.reply(500, {"error": {"code": "internal", "message": "catalog unavailable"}})
            rows = state["rows"] - (1 if FAIL == "short" else 0)
            return self.reply(200, {"contract_id": "ct_test", "state": "committed", "rows_written": rows,
                                    "snapshot": "snap-1"})
        self.reply(404, {})


HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
