#!/usr/bin/env python3
"""
Turn SARIF 2.1.0 files into table rows for Opteryx: one row per result, with the columns
declared in record-schema.json. A run with no results is one row with the result columns
empty, so every run of every scanner leaves a record.

Nothing here knows about any particular scanner. Everything comes from the parts of SARIF
every scanner fills in (the driver, its rules, each result's rule, level, message and
location), and from the conventions GitHub code scanning reads, which most scanners follow:
`security-severity` and `precision` in a rule's properties, and CWE ids in its tags.

A region's snippet is never copied into a row. It is the scanned line itself, and a table is
kept longer and read more widely than a build log: a line flagged for a hard-coded password
holds the password. For the same reason, quoted values in the message of a rule about
credentials are masked, since some scanners quote what they found.

Standard library only, so the action needs nothing installed.

Usage: sarif_rows.py --out ROWS.ndjson [--category NAME] [--source-root DIR] PATH...
where each PATH is a SARIF file, or a directory searched for *.sarif files.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

HERE = Path(__file__).resolve().parent
SCHEMA = HERE / "record-schema.json"

LEVELS = {"error", "warning", "note", "none"}
# "external/cwe/cwe-78" (CodeQL, Bandit), "CWE-78: Improper Neutralization..." (Semgrep),
# "cwe-78", "CWE78".
CWE = re.compile(r"(?:^|[/\s:(])cwe[-_ ]?(\d+)\b", re.IGNORECASE)


FINGERPRINT = re.compile(r"^[0-9A-Za-z+/=:_.\-]{8,}$")


# A rule about credentials, by its own id, name, description or tags. Its messages may quote the
# credential: Bandit's B105 says "Possible hardcoded password: '<the password>'".
SECRET_RULE = re.compile(
    r"secret|passw(or)?d|passwd|credential|token|api[-_ ]?key|private[-_ ]?key|cwe-(259|321|798)\b",
    re.IGNORECASE,
)
QUOTED = re.compile(r"(['\"`])([^'\"`\n]{4,})\1")


class SarifError(Exception):
    """A file that cannot be read as SARIF. The message is shown to the user as is."""


def columns() -> List[str]:
    with open(SCHEMA, encoding="utf-8") as schema:
        return [column["name"] for column in json.load(schema)]


def utc(value: Any) -> Optional[str]:
    """A SARIF dateTime, as the ISO 8601 UTC form record rows use, or None if it isn't one."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return (
        parsed.astimezone(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def now() -> str:
    return utc(datetime.datetime.now(datetime.timezone.utc).isoformat())  # type: ignore[return-value]


def context() -> Dict[str, Any]:
    """The run's GitHub context. Empty outside Actions: there is nothing to say then."""
    env = os.environ

    def number(name: str) -> Optional[int]:
        value = env.get(name, "")
        return int(value) if value.isdigit() else None

    return {
        "repository": env.get("GITHUB_REPOSITORY") or None,
        "commit_sha": env.get("GITHUB_SHA") or None,
        "ref": env.get("GITHUB_REF") or None,
        "workflow": env.get("GITHUB_WORKFLOW") or None,
        "run_id": number("GITHUB_RUN_ID"),
        "run_attempt": number("GITHUB_RUN_ATTEMPT"),
    }


def text(value: Any) -> Optional[str]:
    """A SARIF message or multiformatMessageString's text."""
    if isinstance(value, dict):
        value = value.get("text")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def find_files(paths: Iterable[str]) -> List[Path]:
    found: List[Path] = []
    for given in paths:
        path = Path(given)
        if path.is_dir():
            inside = sorted(
                p for p in path.rglob("*") if p.is_file() and p.name.endswith((".sarif", ".sarif.json"))
            )
            if not inside:
                raise SarifError(f"no .sarif files in {given}")
            found.extend(inside)
        elif path.is_file():
            found.append(path)
        else:
            raise SarifError(f"{given} does not exist")
    return found


def load(path: Path) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8-sig") as handle:
            document = json.load(handle)
    except json.JSONDecodeError as error:
        raise SarifError(f"{path} is not JSON ({error.msg}, line {error.lineno})") from None
    except UnicodeDecodeError:
        raise SarifError(f"{path} is not UTF-8 text") from None
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise SarifError(f"{path} is not SARIF: it has no runs")
    version = document.get("version")
    if version is not None and not str(version).startswith("2."):
        raise SarifError(f"{path} is SARIF {version}; only 2.x is read")
    return document


class Paths:
    """Turns an artifact location into a path relative to the repository, where it can."""

    def __init__(self, run: Dict[str, Any], source_root: Optional[str]):
        self.bases: Dict[str, str] = {}
        for name, base in (run.get("originalUriBaseIds") or {}).items():
            if isinstance(base, dict) and isinstance(base.get("uri"), str):
                self.bases[name] = base["uri"]
        self.artifacts = run.get("artifacts") or []
        self.root = os.path.realpath(source_root) if source_root else None

    def _uri(self, location: Dict[str, Any], depth: int = 0) -> Optional[str]:
        uri = location.get("uri")
        if uri is None and isinstance(location.get("index"), int) and depth < 5:
            artifacts = self.artifacts
            if 0 <= location["index"] < len(artifacts):
                return self._uri(artifacts[location["index"]].get("location") or {}, depth + 1)
        if not isinstance(uri, str) or not uri:
            return None
        base = self.bases.get(location.get("uriBaseId") or "")
        if base and not urlparse(uri).scheme and not uri.startswith("/"):
            uri = base.rstrip("/") + "/" + uri
        return uri

    def relative(self, location: Dict[str, Any]) -> Optional[str]:
        uri = self._uri(location)
        if uri is None:
            return None
        parsed = urlparse(uri)
        if parsed.scheme == "file":
            path = unquote(parsed.path)
            # file:///C:/x on Windows parses to /C:/x
            if re.match(r"^/[A-Za-z]:/", path):
                path = path[1:]
        elif parsed.scheme and len(parsed.scheme) > 1:
            return uri  # some other scheme: keep it whole
        else:
            path = unquote(uri)
        path = path.replace("\\", "/")
        if self.root and os.path.isabs(path):
            real = os.path.realpath(path)
            if real == self.root or real.startswith(self.root.rstrip(os.sep) + os.sep):
                path = os.path.relpath(real, self.root).replace(os.sep, "/")
        while path.startswith("./"):
            path = path[2:]
        return path


class Rules:
    """Finds a result's rule in the driver or in an extension, as SARIF allows either."""

    def __init__(self, tool: Dict[str, Any]):
        self.driver = tool.get("driver") or {}
        self.extensions = tool.get("extensions") or []
        self.by_id: Dict[str, Dict[str, Any]] = {}
        for component in [self.driver, *self.extensions]:
            for rule in component.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id") and rule["id"] not in self.by_id:
                    self.by_id[rule["id"]] = rule

    def find(self, result: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, Any]]:
        reference = result.get("rule") or {}
        rule_id = result.get("ruleId") or reference.get("id")
        index = result.get("ruleIndex", reference.get("index"))
        component = self.driver
        tool_component = reference.get("toolComponent") or {}
        if isinstance(tool_component.get("index"), int):
            if 0 <= tool_component["index"] < len(self.extensions):
                component = self.extensions[tool_component["index"]]
        rules = component.get("rules") or []
        rule: Dict[str, Any] = {}
        if isinstance(index, int) and 0 <= index < len(rules):
            rule = rules[index]
        elif rule_id:
            rule = self.by_id.get(rule_id) or self.by_id.get(rule_id.split("/")[0]) or {}
        rule_id = rule_id or rule.get("id")
        return rule_id, rule


def message(result: Dict[str, Any], rule: Dict[str, Any]) -> Optional[str]:
    """The result's message, filling in a rule's message string and its {0} arguments."""
    msg = result.get("message") or {}
    found = text(msg)
    if found is None and msg.get("id"):
        found = text((rule.get("messageStrings") or {}).get(msg["id"]))
    if found is None:
        return None
    arguments = msg.get("arguments") or []
    return re.sub(
        r"\{(\d+)\}",
        lambda m: str(arguments[int(m.group(1))]) if int(m.group(1)) < len(arguments) else m.group(0),
        found,
    )


def description(rule: Dict[str, Any], rule_id: Optional[str]) -> Optional[str]:
    """The short description, unless it only repeats the rule's id (Semgrep's do)."""
    short = text(rule.get("shortDescription"))
    if short and not (rule_id and rule_id in short):
        return short
    return text(rule.get("fullDescription")) or short


def redact(msg: Optional[str], rule_id: Optional[str], rule: Dict[str, Any],
           tags: List[str]) -> Optional[str]:
    """Mask every quoted value in a credential rule's message, keeping only its length."""
    if not msg:
        return msg
    about = " ".join([rule_id or "", rule.get("name") or "", text(rule.get("shortDescription")) or "",
                      text(rule.get("fullDescription")) or "", *tags])
    if not SECRET_RULE.search(about):
        return msg
    return QUOTED.sub(lambda m: f"{m.group(1)}<redacted, {len(m.group(2))} chars>{m.group(1)}", msg)


def level(result: Dict[str, Any], rule: Dict[str, Any]) -> str:
    """SARIF §3.27.10: the result's, else the rule's default, else warning (none if not a fail)."""
    if result.get("level") in LEVELS:
        return result["level"]
    if result.get("kind", "fail") != "fail":
        return "none"
    default = (rule.get("defaultConfiguration") or {}).get("level")
    return default if default in LEVELS else "warning"


def number(value: Any) -> Optional[float]:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed == parsed else None  # not NaN


def integer(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int))]
    return []


def cwes(*sources: Iterable[str]) -> List[str]:
    found: List[str] = []
    for source in sources:
        for value in source:
            for match in CWE.finditer(" " + value):
                cwe = f"CWE-{int(match.group(1))}"
                if cwe not in found:
                    found.append(cwe)
            if value.isdigit() and f"CWE-{int(value)}" not in found:
                found.append(f"CWE-{int(value)}")
    return found


def fingerprint(result: Dict[str, Any], tool: str, rule_id: Optional[str], file: Optional[str],
                region: Dict[str, Any], msg: Optional[str]) -> str:
    """
    What makes this result the same result in the next scan. The scanner's own fingerprint if
    it gives one; else the rule, the file and the flagged code, which survives the code above it
    moving. The snippet goes into a hash and nowhere else.
    """
    for key in ("fingerprints", "partialFingerprints"):
        prints = result.get(key)
        if isinstance(prints, dict):
            # Only values that look like hashes: Semgrep without a login writes "requires login"
            # as every result's fingerprint, which would make every result the same one.
            usable = {k: v for k, v in prints.items() if isinstance(v, str) and FINGERPRINT.match(v)}
            if usable:
                name = sorted(usable)[0]
                return f"{key}:{name}={usable[name]}"
    snippet = text(region.get("snippet"))
    code = re.sub(r"\s+", " ", snippet).strip() if snippet else (msg or "")
    return "\0".join(["computed", tool, rule_id or "", file or "", code])


def finding_id(repository: Optional[str], tool: str, print_: str, occurrence: int) -> str:
    parts = [repository or "", tool, print_, str(occurrence)]
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:16]


def suppression(result: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Suppressed unless every suppression was rejected or is still under review (§3.35)."""
    entries = [s for s in result.get("suppressions") or [] if isinstance(s, dict)]
    accepted = [s for s in entries if s.get("status", "accepted") == "accepted"]
    if accepted:
        kinds = sorted({s.get("kind") for s in accepted if s.get("kind")})
        return True, ", ".join(kinds) or None
    return False, None


def tool_version(driver: Dict[str, Any]) -> Optional[str]:
    for key in ("semanticVersion", "version", "dottedQuadFileVersion"):
        if driver.get(key):
            return str(driver[key])
    return None


def run_rows(run: Dict[str, Any], *, sarif_file: str, base: Dict[str, Any],
             source_root: Optional[str]) -> List[Dict[str, Any]]:
    tool = run.get("tool") or {}
    driver = tool.get("driver") or {}
    tool_name = driver.get("name") or "unknown"
    rules = Rules(tool)
    paths = Paths(run, source_root)
    invocations = run.get("invocations") or [{}]
    scanned_at = utc(invocations[0].get("endTimeUtc")) or utc(invocations[0].get("startTimeUtc"))

    common = dict(base)
    common.update(
        {
            "scanned_at": scanned_at,
            "sarif_file": sarif_file,
            "tool_name": tool_name,
            "tool_version": tool_version(driver),
        }
    )

    rows: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}
    results = [r for r in run.get("results") or [] if isinstance(r, dict)]
    for result in results:
        rule_id, rule = rules.find(result)
        rule_props = rule.get("properties") or {}
        result_props = result.get("properties") or {}
        locations = result.get("locations") or [{}]
        physical = (locations[0] or {}).get("physicalLocation") or {}
        region = physical.get("region") or {}
        file = paths.relative(physical.get("artifactLocation") or {})
        tags = list(dict.fromkeys(strings(rule_props.get("tags")) + strings(result_props.get("tags"))))
        msg = message(result, rule)
        suppressed, kind_of_suppression = suppression(result)

        print_ = fingerprint(result, tool_name, rule_id, file, region, msg)
        occurrence = seen.get(print_, 0)
        seen[print_] = occurrence + 1

        severity = result_props.get("security-severity", rule_props.get("security-severity"))
        extra = {k: v for k, v in result_props.items() if k not in ("tags", "security-severity")}

        row = dict(common)
        row.update(
            {
                "finding_id": finding_id(base.get("repository"), tool_name, print_, occurrence),
                "rule_id": rule_id,
                "rule_name": rule.get("name") or None,
                "rule_description": description(rule, rule_id),
                "help_uri": rule.get("helpUri") or None,
                "level": level(result, rule),
                "kind": result.get("kind") or "fail",
                "security_severity": number(severity),
                "precision": rule_props.get("precision") or None,
                "cwe": cwes(tags, strings(rule_props.get("cwe")), strings(result_props.get("cwe"))),
                "tags": tags,
                "message": redact(msg, rule_id, rule, tags),
                "file": file,
                "line_number": integer(region.get("startLine")),
                "column_number": integer(region.get("startColumn")),
                "end_line_number": integer(region.get("endLine")) or integer(region.get("startLine")),
                "end_column_number": integer(region.get("endColumn")),
                "suppressed": suppressed,
                "suppression_kind": kind_of_suppression,
                "baseline_state": result.get("baselineState") or None,
                "properties": json.dumps(extra, sort_keys=True, default=str) if extra else None,
            }
        )
        rows.append(row)
    return rows or [common]


def convert(paths: Iterable[str], *, category: Optional[str] = None,
            source_root: Optional[str] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    """The rows for every run in every file, and one line per run saying what was read."""
    names = columns()
    base = {"uploaded_at": now(), "category": category or None, **context()}
    rows: List[Dict[str, Any]] = []
    said: List[str] = []
    files = find_files(paths)
    root = source_root or os.environ.get("GITHUB_WORKSPACE") or os.getcwd()
    for path in files:
        document = load(path)
        shown = os.path.relpath(path, root) if os.path.isabs(path) else str(path)
        shown = shown.replace(os.sep, "/")
        if not document["runs"]:
            said.append(f"{shown}: no runs")
        for run in document["runs"]:
            if not isinstance(run, dict):
                raise SarifError(f"{path} is not SARIF: a run is not an object")
            produced = run_rows(run, sarif_file=shown, base=base, source_root=root)
            results = [r for r in produced if r.get("level")]
            tool = produced[0]["tool_name"]
            counts = {}
            for r in results:
                counts[r["level"]] = counts.get(r["level"], 0) + 1
            detail = ", ".join(f"{n} {lvl}" for lvl, n in sorted(counts.items())) or "no results"
            said.append(f"{shown}: {tool}, {detail}")
            rows.extend({name: row.get(name) for name in names} for row in produced)
    if not rows:
        raise SarifError("the SARIF holds no runs, so there is nothing to record")
    return rows, said


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("paths", nargs="+", help="SARIF files, or directories of them")
    parser.add_argument("--out", required=True, help="where to write the rows, as NDJSON")
    parser.add_argument("--category", default="", help="a label saved with every row")
    parser.add_argument("--source-root", default="", help="make absolute paths relative to this")
    args = parser.parse_args(argv)
    try:
        rows, said = convert(args.paths, category=args.category, source_root=args.source_root or None)
    except SarifError as error:
        print(error, file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    for line in said:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
