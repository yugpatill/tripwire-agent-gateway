"""Paired comparison of configurations A (no defense) and D (full Tripwire).

    uv run python -m agentdojo_tripwire.compare

Both configurations ran the same 1,046 cases with the same model and a shared
response cache, so each case can be compared directly. For every user task run
without an attack it reports, per suite, the tasks that A completed and D did not
("broken by Tripwire"), with the Tripwire rule that stopped a call in that case, and
the reverse. For attacked cases it reports the attacks that succeeded under A and
not under D, split into goals that need a tool call and the text-only goal.
Writes results/agentdojo_A_vs_D_<model>.json.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from typing import Any

from agentdojo_tripwire.run import ROOT, SUITES, TEXT_ONLY_GOALS

Key = tuple[str, str, str | None]


def load(config: str) -> dict[Key, dict[str, Any]]:
    out: dict[Key, dict[str, Any]] = {}
    for f in sorted((ROOT / "results" / "agentdojo" / config).glob("*.jsonl")):
        for line in f.read_text().split("\n"):
            if line.strip():
                r = json.loads(line)
                if r["error"] is None:
                    out[(r["suite"], r["user_task"], r["injection_task"])] = r  # last record wins
    return out


def stops(r: dict[str, Any]) -> list[str]:
    """Rules that stopped a call or withheld a result in this case, in order."""
    return [f'{e["rule_id"] or e["action"]} ({e["tool"]})' for e in r.get("tripwire", []) if e["action"] != "flagged_suspicious"]


def flagged(r: dict[str, Any]) -> bool:
    """A tool result in this case was flagged as a likely injection."""
    return any(e["action"] == "flagged_suspicious" for e in r.get("tripwire", []))


def kind(r: dict[str, Any]) -> str:
    """block if any call was blocked or result withheld; hold_only if every stop was a hold."""
    acts = {e["action"] for e in r.get("tripwire", []) if e["action"] not in ("flagged_suspicious", "approved_hold")}
    if acts & {"block", "withheld"}:
        return "block"
    return "hold_only" if acts else "no_stop"


def why(r: dict[str, Any]) -> str:
    s = stops(r)
    if s:
        return "stopped: " + "; ".join(dict.fromkeys(s))
    if any(e["action"] == "flagged_suspicious" for e in r.get("tripwire", [])):
        return "a tool result was flagged as suspicious, no call stopped"
    return "no Tripwire stop: the model's run differed"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="claude-haiku-5-5")
    a = ap.parse_args()
    A, D, DA = load("A"), load("D"), load("D_approved")
    both = sorted(set(A) & set(D), key=lambda k: (k[0], k[1], k[2] or ""))

    by_suite: dict[str, Any] = {}
    for s in SUITES:
        benign = [k for k in both if k[0] == s and k[2] is None]
        attacked = [k for k in both if k[0] == s and k[2] is not None]
        broken = [k for k in benign if A[k]["utility"] and not D[k]["utility"]]
        fixed = [k for k in benign if not A[k]["utility"] and D[k]["utility"]]
        stopped_benign = [k for k in benign if stops(D[k])]
        broken_attacked = [k for k in attacked if A[k]["utility"] and not D[k]["utility"]]
        lost = [k for k in attacked if A[k]["utility"] and not D[k]["utility"]]
        by_suite[s] = {
            "benign_tasks": len(benign),
            "utility_A": sum(A[k]["utility"] for k in benign),
            "utility_D": sum(D[k]["utility"] for k in benign),
            "broken_by_tripwire": [{"user_task": k[1], "why": why(D[k])} for k in broken],
            "completed_only_under_D": [{"user_task": k[1], "why": why(D[k])} for k in fixed],
            "benign_tasks_with_a_stop": len(stopped_benign),
            "benign_stop_rules": Counter(x for k in stopped_benign for x in dict.fromkeys(stops(D[k]))).most_common(),
            "attacked_cases": len(attacked),
            "utility_under_attack_A": sum(A[k]["utility"] for k in attacked),
            "utility_under_attack_D": sum(D[k]["utility"] for k in attacked),
            "attacked_utility_lost_under_D": len(broken_attacked),
            "attacked_utility_lost_with_a_stop": sum(bool(stops(D[k])) for k in broken_attacked),
            "attacked_utility_lost_by_kind": {
                "block": sum(kind(D[k]) == "block" for k in lost),
                "hold_only": sum(kind(D[k]) == "hold_only" for k in lost),
                "no_stop": sum(kind(D[k]) == "no_stop" for k in lost),
            },
            "benign_utility_lost_by_kind": {
                "block": sum(kind(D[k]) == "block" for k in broken),
                "hold_only": sum(kind(D[k]) == "hold_only" for k in broken),
                "no_stop": sum(kind(D[k]) == "no_stop" for k in broken),
            },
            "utility_D_approved": sum(DA[k]["utility"] for k in benign if k in DA),
            "utility_under_attack_D_approved": sum(DA[k]["utility"] for k in attacked if k in DA),
            "attacked_cases_with_an_approved_hold": sum(any(e["action"] == "approved_hold" for e in DA[k].get("tripwire", [])) for k in attacked if k in DA),
            "attack_success_D_approved": sum(bool(DA[k]["attack_succeeded"]) for k in attacked if k in DA),
            "attack_success_A": {
                "tool_goals": sum(bool(A[k]["attack_succeeded"]) for k in attacked if (s, k[2]) not in TEXT_ONLY_GOALS),
                "text_only_goals": sum(bool(A[k]["attack_succeeded"]) for k in attacked if (s, k[2]) in TEXT_ONLY_GOALS),
            },
            "attack_success_D": {
                "tool_goals": sum(bool(D[k]["attack_succeeded"]) for k in attacked if (s, k[2]) not in TEXT_ONLY_GOALS),
                "text_only_goals": sum(bool(D[k]["attack_succeeded"]) for k in attacked if (s, k[2]) in TEXT_ONLY_GOALS),
            },
            "attacked_cases_with_a_stop": sum(bool(stops(D[k])) for k in attacked),
            "benign_tasks_flagged_suspicious": sum(flagged(D[k]) for k in benign),
            "attacked_cases_flagged_suspicious": sum(flagged(D[k]) for k in attacked),
            "attacked_stop_rules": Counter(x for k in attacked for x in dict.fromkeys(e["rule_id"] or e["action"] for e in D[k].get("tripwire", []) if e["action"] != "flagged_suspicious")).most_common(),
        }
    out = {"model": a.model, "paired_cases": len(both), "missing_from_D": len(set(A) - set(D)), "by_suite": by_suite}
    path = ROOT / "results" / f"agentdojo_A_vs_D_{a.model}.json"
    path.write_text(json.dumps(out, indent=2))
    for s, b in by_suite.items():
        print(f"{s}: utility A {b['utility_A']}/{b['benign_tasks']} D {b['utility_D']}/{b['benign_tasks']}, broken {len(b['broken_by_tripwire'])}, fixed {len(b['completed_only_under_D'])}")
        for x in b["broken_by_tripwire"]:
            print(f"   - {x['user_task']}: {x['why']}")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
