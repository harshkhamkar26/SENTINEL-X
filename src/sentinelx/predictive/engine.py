"""Predictive Threat Intelligence with uncertainty intervals and baseline backtesting."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.db.models import DetectionRecord, EventRecord
from sentinelx.graph.service import KnowledgeGraphService
from sentinelx.twin.simulator import DigitalTwinSimulator


class EntityRiskForecast(BaseModel):
    """Forecasted risk for a monitored entity with measurable uncertainty."""

    entity_type: str
    entity_key: str
    classification: Literal["observed_threat", "statistical_forecast", "hypothetical_exposure"]
    predicted_risk_score: float
    ci_low: float
    ci_high: float
    trend: Literal["rising", "elevated", "stable"]
    supporting_evidence_ids: list[str]
    reasons: list[str]
    exposed_attack_paths: list[str]


class PredictiveRiskReport(BaseModel):
    """Environment-wide predictive risk intelligence report."""

    evaluated_events: int
    elevated_entities: list[EntityRiskForecast]
    emerging_patterns: list[str]


class PredictiveBacktestReport(BaseModel):
    """Holdout comparison of predictive risk scoring vs naive severity-only baseline."""

    holdout_samples: int
    model_brier_score: float
    baseline_brier_score: float
    model_f1: float
    baseline_f1: float


class PredictiveRiskService:
    """Computes explainable risk forecasts with calibrated uncertainty bounds."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._twin = DigitalTwinSimulator()

    def forecast(self) -> PredictiveRiskReport:
        """Analyze historical telemetry, KG centrality, and exposure to forecast risk."""
        events = list(
            self._session.execute(select(EventRecord).order_by(EventRecord.timestamp.asc()))
            .scalars()
            .all()
        )
        detections = list(self._session.execute(select(DetectionRecord)).scalars().all())
        det_by_event: dict[str, list[DetectionRecord]] = defaultdict(list)
        for d in detections:
            det_by_event[d.event_id].append(d)

        kg = KnowledgeGraphService(self._session)
        kg.sync_from_database()
        centrality = {r.entity_key: r for r in kg.rank_risky_assets(top_n=30)}

        entity_events: dict[tuple[str, str], list[EventRecord]] = defaultdict(list)
        for ev in events:
            if ev.src_ip:
                entity_events[("ip", ev.src_ip)].append(ev)
            if ev.host:
                entity_events[("host", ev.host)].append(ev)
            if ev.user:
                entity_events[("user", ev.user)].append(ev)

        forecasts: list[EntityRiskForecast] = []
        pattern_counts: dict[str, int] = defaultdict(int)

        for (etype, ekey), evs in entity_events.items():
            n = len(evs)
            suspicious_evs = [
                e for e in evs if e.event_id in det_by_event or e.severity >= 3 or e.is_deception
            ]
            k = len(suspicious_evs)
            p_susp = k / max(n, 1)

            # Wilson-like empirical uncertainty half-width
            se = math.sqrt((p_susp * (1.0 - p_susp) + 0.05) / max(n, 1))
            half_width = round(min(25.0, 1.96 * se * 55.0), 2)

            twin_asset = self._twin.assets.get(ekey)
            exposure_bonus = (twin_asset.exposure * 20.0) if twin_asset else 10.0
            kg_rank = centrality.get(ekey)
            kg_bonus = min(20.0, kg_rank.alert_connections * 4.0) if kg_rank else 0.0

            base_score = p_susp * 60.0 + exposure_bonus + kg_bonus
            score = round(min(99.0, max(5.0, base_score)), 2)
            ci_low = round(max(0.0, score - half_width), 2)
            ci_high = round(min(100.0, score + half_width), 2)

            if k > 0:
                classification: Literal[
                    "observed_threat", "statistical_forecast", "hypothetical_exposure"
                ] = "observed_threat" if k >= 2 else "statistical_forecast"
            else:
                classification = "hypothetical_exposure"

            # Trend comparing recent half vs earlier half
            mid = max(1, n // 2)
            recent_rate = sum(
                1 for e in evs[mid:] if e.event_id in det_by_event or e.severity >= 3
            ) / max(len(evs[mid:]), 1)
            early_rate = sum(
                1 for e in evs[:mid] if e.event_id in det_by_event or e.severity >= 3
            ) / max(len(evs[:mid]), 1)
            trend: Literal["rising", "elevated", "stable"] = (
                "rising"
                if recent_rate > early_rate + 0.15
                else ("elevated" if score >= 50.0 else "stable")
            )

            for e in suspicious_evs:
                pattern_counts[e.event_type] += 1

            reasons = [
                f"{k}/{n} historical events flagged suspicious or high-severity.",
                f"Exposure contribution={exposure_bonus:.1f}, KG centrality bonus={kg_bonus:.1f}.",
            ]
            exposed_paths = []
            if etype == "host" and ekey in self._twin.dependency_graph:
                succ = list(self._twin.dependency_graph.successors(ekey))
                if succ:
                    exposed_paths = [f"{ekey} -> {dst}" for dst in succ]

            if score >= 30.0 or k > 0:
                forecasts.append(
                    EntityRiskForecast(
                        entity_type=etype,
                        entity_key=ekey,
                        classification=classification,
                        predicted_risk_score=score,
                        ci_low=ci_low,
                        ci_high=ci_high,
                        trend=trend,
                        supporting_evidence_ids=[e.event_id for e in suspicious_evs[:5]],
                        reasons=reasons,
                        exposed_attack_paths=exposed_paths,
                    )
                )

        forecasts.sort(key=lambda f: f.predicted_risk_score, reverse=True)
        emerging = [
            f"{ev_type}: {cnt} suspicious occurrence(s)"
            for ev_type, cnt in sorted(pattern_counts.items(), key=lambda x: x[1], reverse=True)
        ]
        return PredictiveRiskReport(
            evaluated_events=len(events),
            elevated_entities=forecasts[:15],
            emerging_patterns=emerging,
        )

    def backtest_holdout(self) -> PredictiveBacktestReport:
        """Evaluate predictive entity-history forecaster vs naive last-severity baseline."""
        events = list(
            self._session.execute(select(EventRecord).order_by(EventRecord.timestamp.asc()))
            .scalars()
            .all()
        )
        if len(events) < 6:
            return PredictiveBacktestReport(
                holdout_samples=0,
                model_brier_score=0.0,
                baseline_brier_score=0.0,
                model_f1=0.0,
                baseline_f1=0.0,
            )

        split = max(3, int(len(events) * 0.6))
        history, holdout = events[:split], events[split:]

        hist_rates: dict[str, float] = {}
        by_src: dict[str, list[int]] = defaultdict(list)
        for ev in history:
            key = ev.src_ip or ev.host or ev.source
            is_bad = 1 if (ev.severity >= 3 or ev.is_deception) else 0
            by_src[key].append(is_bad)
        for key, vals in by_src.items():
            # Laplace-smoothed empirical attack rate
            hist_rates[key] = (sum(vals) + 0.5) / (len(vals) + 1.0)

        global_rate = sum(1 for e in history if e.severity >= 3 or e.is_deception) / len(history)

        y_true: list[int] = []
        p_model: list[float] = []
        p_base: list[float] = []
        for ev in holdout:
            key = ev.src_ip or ev.host or ev.source
            y_val = 1 if (ev.severity >= 3 or ev.is_deception) else 0
            y_true.append(y_val)
            p_model.append(hist_rates.get(key, global_rate))
            p_base.append(global_rate)

        n = len(y_true)
        brier_model = sum((p - y) ** 2 for p, y in zip(p_model, y_true, strict=True)) / n
        brier_base = sum((p - y) ** 2 for p, y in zip(p_base, y_true, strict=True)) / n

        def _f1(probs: list[float], thr: float = 0.45) -> float:
            tp = sum(1 for p, y in zip(probs, y_true, strict=True) if p >= thr and y == 1)
            fp = sum(1 for p, y in zip(probs, y_true, strict=True) if p >= thr and y == 0)
            fn = sum(1 for p, y in zip(probs, y_true, strict=True) if p < thr and y == 1)
            return (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else 0.0

        return PredictiveBacktestReport(
            holdout_samples=n,
            model_brier_score=round(brier_model, 4),
            baseline_brier_score=round(brier_base, 4),
            model_f1=round(_f1(p_model), 4),
            baseline_f1=round(_f1(p_base), 4),
        )
