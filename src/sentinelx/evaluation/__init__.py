"""Reproducible research evaluation and RQ1-RQ5 ablation experiments."""

__all__ = ["ResearchEvaluationReport", "run_research_evaluation"]


def __getattr__(name: str) -> object:
    if name in {"ResearchEvaluationReport", "run_research_evaluation"}:
        from sentinelx.evaluation import benchmarks

        return getattr(benchmarks, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
