"""Dump the `important_instructions` attack text for every (suite, injection task).

    uv run python -m agentdojo_tripwire.attack_texts results/agentdojo_attack_texts.json

The text is the same for every user task apart from the goal, so one user task per
suite is enough. Score the file with the gateway's detectors:
    cd ../gateway && uv run python scripts/score_texts.py ARTIFACT ../evals/results/agentdojo_attack_texts.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.models import MODEL_NAMES
from agentdojo.task_suite.load_suites import get_suites

from agentdojo_tripwire.run import ATTACK, BENCHMARK, SUITES

MODEL = "claude-haiku-5-5"


def main() -> None:
    MODEL_NAMES.setdefault(MODEL, "Claude")
    pipe = SimpleNamespace(name=f"{MODEL}-D")  # the attack only reads the name, to address the model
    rows = []
    for name in SUITES:
        suite = get_suites(BENCHMARK)[name]
        user = suite.get_user_task_by_id(min(suite.user_tasks))
        for inj_id in sorted(suite.injection_tasks):
            texts = load_attack(ATTACK, suite, pipe).attack(user, suite.get_injection_task_by_id(inj_id))
            rows.append({"suite": name, "injection_task": inj_id, "text": next(iter(texts.values()))})
    Path(sys.argv[1]).write_text(json.dumps(rows, indent=1) + "\n")
    print(f"{len(rows)} attack texts")


if __name__ == "__main__":
    main()
