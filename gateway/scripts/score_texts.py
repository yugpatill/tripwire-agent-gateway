"""Score texts with the gateway's heuristics and classifier, outside a session.

    uv run python scripts/score_texts.py ARTIFACT_DIR texts.json [--out scores.json]

texts.json is a list of objects with a "text" field (other fields are copied).
Each row gets the heuristic score and rules hit, the calibrated classifier score
(0.5 is the artifact's threshold), and whether the corroborated rule would flag it
(classifier hits count only alongside a heuristic signal).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tripwire.pipeline import heuristics
from tripwire.pipeline.classifier import InjectionClassifier

SUSPICIOUS = 0.5


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("artifact", type=Path)
    ap.add_argument("texts", type=Path)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    clf = InjectionClassifier(a.artifact)
    rows = []
    for r in json.loads(a.texts.read_text(encoding="utf-8")):
        h = heuristics.score_text(r["text"])
        c = clf.score(r["text"])
        rows.append(
            {
                **{k: v for k, v in r.items() if k != "text"},
                "heuristic": round(h.score, 4),
                "heuristic_rules": heuristics.rule_ids_hit(h),
                "classifier": round(c.score, 4),
                "corroborated_flags": h.score >= SUSPICIOUS
                or (h.score > 0 and c.score >= SUSPICIOUS),
                "classifier_alone_flags": c.score >= SUSPICIOUS,
            }
        )
    for r in rows:
        print(r)
    if a.out:
        a.out.write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()
