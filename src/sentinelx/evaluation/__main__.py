"""CLI entrypoint for `python -m sentinelx.evaluation`."""

from __future__ import annotations

import json

from sentinelx.evaluation.benchmarks import run_research_evaluation

if __name__ == "__main__":
    print(json.dumps(run_research_evaluation().model_dump(), indent=2))
