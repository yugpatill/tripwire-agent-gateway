"""Export a read-only snapshot of a running gateway for the static demo site.

    uv run python scripts/export_demo_snapshot.py --url http://127.0.0.1:8000 \\
        --out ../web/public/demo

Signs in as the read-only demo account (so the snapshot holds exactly what a demo
visitor already sees, with the gateway's own redaction), and saves every console
read and every playground replay as JSON:

    console/{summary-24,summary-168,summary-720,events,sessions,approvals,tools,
             policy-active,policy-schema,policy-mode,policy-test,evals}.json
    console/traces/<session_id>.json
    playground/scenarios.json, playground/runs/<run_id>.json
    meta.json (exported_at, counts)

Then it checks the whole snapshot: every string goes through the gateway's
secrets detector, and the export fails if anything looks like a key, token,
password, private address or local path. The one exception is text that appears
verbatim in the committed playground fixtures (scenario YAML and mock servers):
those are fictional values the attacks are about, already public in this repo
(for example the fake `ghp_FAKE...` token and `/home/user/.ssh` paths). Every
such allowance is listed. No write endpoint is called.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from tripwire.pipeline.secrets import find_secrets

HOURS = (24, 24 * 7, 24 * 30)
PRESETS_VARIANTS = ("", "-scripted", "-live")

# Things that must never reach a public static site.
LEAKS = {
    "tripwire api key": re.compile(r"\btw_[A-Za-z0-9_-]{16,}"),
    "anthropic key": re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}"),
    "openai key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),
    "password field": re.compile(
        r'"(?:password|passwd|secret|api_key|token)"\s*:\s*"[^"*\[]', re.I
    ),
    "private address": re.compile(
        r"\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?\b"
    ),
    "compose hostname": re.compile(r"\b(?:postgres|redis|mock-mcp|gateway|jaeger):\d{2,5}\b"),
    "local path": re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/"),
}


def strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in strings(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [s for i, v in enumerate(value) for s in strings(v, f"{path}[{i}]")]
    return []


FIXTURES = Path(__file__).resolve().parents[1] / "src" / "tripwire" / "playground"


def fixture_text() -> str:
    """The committed fictional playground data: scenario YAML, and every string
    constant in the mock servers (parsed, so escapes and concatenation resolve)."""
    parts = [f.read_text(encoding="utf-8") for f in sorted(FIXTURES.glob("scenarios/*.yaml"))]
    for f in sorted(FIXTURES.glob("mock_servers/*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        parts += [
            n.value
            for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
    return "\n".join(parts)


def audit(
    files: dict[str, Any], extra_forbidden: list[str], fixtures: str
) -> tuple[list[str], set[str]]:
    """(problems, allowed fixture values)."""
    problems: list[str] = []
    allowed: set[str] = set()

    def report(where: str, label: str, value: str) -> None:
        if value and value in fixtures:
            allowed.add(f"{label}: {value[:60]}")
        else:
            problems.append(f"{where}: {label}: {value[:40]}")

    for name, data in files.items():
        blob = json.dumps(data)
        for label, rx in LEAKS.items():
            for m in rx.finditer(blob):
                report(name, label, m.group(0))
        for word in extra_forbidden:
            if word and word in blob:
                problems.append(f"{name}: a configured secret value appears verbatim")
        for path, text in strings(data):
            for match in find_secrets(text):
                report(f"{name} {path}", match.kind, text[match.start : match.end])
    return problems, allowed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()

    c = httpx.Client(base_url=a.url, timeout=60)
    creds = c.get("/v1/auth/demo").raise_for_status().json()
    me = c.post("/v1/auth/login", json=creds).raise_for_status().json()
    if me["can_write"]:
        sys.exit("refusing to export as an account that can write")

    def get(path: str, **params: Any) -> Any:
        return c.get(path, params=params).raise_for_status().json()

    files: dict[str, Any] = {}
    for h in HOURS:
        files[f"console/summary-{h}.json"] = get("/v1/metrics/summary", hours=h)
    events: list[Any] = []
    before = None
    while True:
        page = get("/v1/events", limit=200, **({"before": before} if before else {}))
        events += page["items"]
        before = page.get("next_before")
        if not before:
            break
    files["console/events.json"] = events
    sessions = get("/v1/sessions", limit=200)
    files["console/sessions.json"] = sessions
    for s in sessions:
        files[f"console/traces/{s['id']}.json"] = get(f"/v1/sessions/{s['id']}/trace")
    files["console/approvals.json"] = get("/v1/approvals", limit=500)
    files["console/tools.json"] = get("/v1/tools")
    active = get("/v1/policies/active")
    files["console/policy-active.json"] = active
    files["console/policy-schema.json"] = get("/v1/policies/schema")
    files["console/policy-mode.json"] = get("/v1/policies/mode")
    files["console/policy-test.json"] = (
        c.post("/v1/policies/test", json={"yaml": active["yaml"]}).raise_for_status().json()
    )
    files["console/evals.json"] = get("/v1/evals")

    scenarios = get("/v1/playground/scenarios")
    files["playground/scenarios.json"] = scenarios
    for sc in scenarios["presets"]:
        for v in PRESETS_VARIANTS:
            rid = f"replay-{sc['id']}{v}"
            r = c.get(f"/v1/playground/runs/{rid}")
            if r.status_code == 200:
                files[f"playground/runs/{rid}.json"] = r.json()

    newest = max((e["created_at"] for e in events), default=None)
    files["meta.json"] = {
        "exported_at": datetime.now(UTC).isoformat(),
        "newest_event_at": newest,
        "events": len(events),
        "sessions": len(sessions),
        "runs": sorted(k.split("/")[-1][:-5] for k in files if k.startswith("playground/runs/")),
        "trace_ids": [s["id"] for s in sessions],
    }

    forbidden = [
        os.environ.get(k, "")
        for k in ("ADMIN_PASSWORD", "JWT_SECRET", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")
    ]
    problems, allowed = audit(files, [f for f in forbidden if len(f) >= 8], fixture_text())
    for a_ in sorted(allowed):
        print(f"allowed (fictional, in playground fixtures): {a_}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        sys.exit(f"snapshot check failed: {len(problems)} problem(s); nothing written")

    for name, data in files.items():
        path = a.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8"
        )
    print(
        f"wrote {len(files)} files to {a.out}: {len(events)} events, "
        f"{len(sessions)} sessions; check passed"
    )


if __name__ == "__main__":
    main()
