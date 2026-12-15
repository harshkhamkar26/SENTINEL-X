"""ML training, anomaly detection, threshold tuning, SHAP attribution, and PSI drift."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.core.logging import get_logger
from sentinelx.db.models import DetectionRecord, EventRecord, MLModelVersionRecord
from sentinelx.ml.features import FEATURE_COLUMNS, extract_feature_dataframe, group_time_split

logger = get_logger(__name__)


class FeatureAttribution(BaseModel):
    """SHAP feature attribution entry explaining a prediction."""

    feature: str
    value: float
    shap_contribution: float


class MLScoreResult(BaseModel):
    """Explainable ML risk and anomaly score for an event."""

    event_id: str
    model_id: str
    model_version: int
    attack_probability: float
    anomaly_score: float
    combined_risk_score: float
    predicted_malicious: bool
    top_attributions: list[FeatureAttribution]


class TrainingReport(BaseModel):
    """Holdout metrics and metadata for a newly trained model version."""

    model_id: str
    model_name: str
    version: int
    threshold: float
    train_samples: int
    holdout_samples: int
    metrics: dict[str, float]


class FeatureDriftStat(BaseModel):
    """Population Stability Index and shift stats for one feature."""

    feature: str
    psi: float
    mean_shift_z: float
    drifted: bool


class DriftReport(BaseModel):
    """Model feature drift monitoring report."""

    model_id: str
    model_version: int
    evaluated_samples: int
    overall_max_psi: float
    drift_detected: bool
    features: list[FeatureDriftStat]


def _events_to_dicts(events: list[EventRecord]) -> list[dict[str, Any]]:
    return [
        {
            "event_id": e.event_id,
            "timestamp": e.timestamp,
            "source": e.source,
            "src_ip": e.src_ip,
            "dst_ip": e.dst_ip,
            "dst_port": e.dst_port,
            "domain": e.domain,
            "process_name": e.process_name,
            "is_deception": e.is_deception,
            "injection_suspected": e.injection_suspected,
            "event_type": e.event_type,
            "labels": e.labels,
        }
        for e in events
    ]


def _compute_baseline_stats(df: pd.DataFrame) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}
    for col in FEATURE_COLUMNS:
        vals = df[col].to_numpy(dtype=float)
        edges = np.quantile(vals, [0.0, 0.25, 0.5, 0.75, 1.0]).tolist()
        hist, _ = np.histogram(vals, bins=np.unique(edges) if len(set(edges)) > 1 else 2)
        probs = (hist + 1e-6) / (hist.sum() + 1e-6 * len(hist))
        stats[col] = {
            "mean": float(np.mean(vals)),
            "std": float(np.std(vals)) if np.std(vals) > 1e-6 else 1.0,
            "bin_edges": edges,
            "bin_probs": probs.tolist(),
        }
    return stats


def _compute_psi(
    expected_probs: list[float],
    actual_vals: np.ndarray,
    bin_edges: list[float],
) -> float:
    unique_edges = np.unique(bin_edges)
    if len(unique_edges) < 2:
        return 0.0
    hist, _ = np.histogram(actual_vals, bins=unique_edges)
    actual_probs = (hist + 1e-6) / (hist.sum() + 1e-6 * len(hist))
    exp = np.asarray(expected_probs, dtype=float)
    if len(exp) != len(actual_probs):
        return 0.0
    return float(np.sum((actual_probs - exp) * np.log(actual_probs / exp)))


def _extract_positive_shap(explainer: shap.TreeExplainer, x_mat: np.ndarray) -> np.ndarray:
    shap_vals = explainer.shap_values(x_mat)
    if isinstance(shap_vals, list):
        pos = np.asarray(shap_vals[1] if len(shap_vals) > 1 else shap_vals[0])
    else:
        arr = np.asarray(shap_vals)
        pos = arr[:, :, 1] if arr.ndim == 3 and arr.shape[2] > 1 else arr
    return pos


class MLIntelligenceService:
    """Trains, evaluates, registers, scores, explains, and monitors ML models."""

    def __init__(
        self,
        session: Session,
        *,
        model_dir: str | Path = "artifacts/models",
        audit_service: AuditService | None = None,
    ) -> None:
        self._session = session
        self._model_dir = Path(model_dir)
        self._audit = audit_service or AuditService(session)

    def train_and_register(
        self,
        *,
        model_name: str = "sentinelx-flow-rf",
        actor: str = "system",
        actor_role: str = "system",
        extra_events: list[dict[str, Any]] | None = None,
    ) -> TrainingReport:
        """Train RandomForest and IsolationForest with grouped holdout and SHAP baseline."""
        db_events = list(
            self._session.execute(select(EventRecord).order_by(EventRecord.timestamp.asc()))
            .scalars()
            .all()
        )
        raw_events = _events_to_dicts(db_events)
        if extra_events:
            raw_events.extend(extra_events)

        df = extract_feature_dataframe(raw_events)
        if len(df) < 10 or df["label"].nunique() < 2:
            raise ValueError(
                "Need at least 10 events spanning both benign and suspicious classes to train."
            )

        train_idx, val_idx = group_time_split(df, test_size=0.25, random_state=42)
        x_all = df[list(FEATURE_COLUMNS)].to_numpy(dtype=float)
        y_all = df["label"].to_numpy(dtype=int)

        x_train, y_train = x_all[train_idx], y_all[train_idx]
        x_val, y_val = x_all[val_idx], y_all[val_idx]

        rf = RandomForestClassifier(
            n_estimators=80,
            max_depth=8,
            class_weight="balanced",
            random_state=42,
        )
        rf.fit(x_train, y_train)

        # Fit IsolationForest on benign subset of training slice (or full training slice if sparse)
        benign_train = x_train[y_train == 0]
        iso_fit_data = benign_train if len(benign_train) >= 4 else x_train
        iso = IsolationForest(contamination=0.15, random_state=42)
        iso.fit(iso_fit_data)

        # Threshold tuning on validation probabilities
        t0 = time.perf_counter()
        val_probs = rf.predict_proba(x_val)[:, 1] if rf.n_classes_ == 2 else np.zeros(len(x_val))
        latency_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(x_val), 1)

        best_threshold = 0.5
        if len(np.unique(y_val)) == 2:
            prec_curve, rec_curve, thresholds = precision_recall_curve(y_val, val_probs)
            best_f1 = -1.0
            for p, r, thr in zip(prec_curve[:-1], rec_curve[:-1], thresholds, strict=False):
                if (p + r) == 0:
                    continue
                f1_val = 2 * p * r / (p + r)
                if f1_val > best_f1 and 0.2 <= float(thr) <= 0.85:
                    best_f1 = f1_val
                    best_threshold = float(thr)

        y_pred = (val_probs >= best_threshold).astype(int)
        metrics: dict[str, float] = {
            "precision": float(precision_score(y_val, y_pred, zero_division=0)),
            "recall": float(recall_score(y_val, y_pred, zero_division=0)),
            "f1": float(f1_score(y_val, y_pred, zero_division=0)),
            "inference_latency_ms": float(round(latency_ms, 4)),
        }
        if len(np.unique(y_val)) == 2:
            metrics["pr_auc"] = float(average_precision_score(y_val, val_probs))
            metrics["roc_auc"] = float(roc_auc_score(y_val, val_probs))
            tn, fp, _, _ = confusion_matrix(y_val, y_pred, labels=[0, 1]).ravel()
            metrics["false_positive_rate"] = float(fp / max(fp + tn, 1))
        else:
            metrics["pr_auc"] = 0.0
            metrics["roc_auc"] = 0.0
            metrics["false_positive_rate"] = 0.0

        # Version & persist artifact
        prev_versions = (
            self._session.execute(
                select(MLModelVersionRecord)
                .where(MLModelVersionRecord.model_name == model_name)
                .order_by(MLModelVersionRecord.version.desc())
            )
            .scalars()
            .all()
        )
        next_version = 1 if not prev_versions else prev_versions[0].version + 1
        for prev in prev_versions:
            if prev.status == "active":
                prev.status = "archived"

        self._model_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = self._model_dir / f"{model_name}_v{next_version}.joblib"
        joblib.dump({"classifier": rf, "anomaly_detector": iso}, artifact_path)

        baseline_stats = _compute_baseline_stats(df.iloc[train_idx])
        model_rec = MLModelVersionRecord(
            model_name=model_name,
            model_type="random_forest+isolation_forest",
            version=next_version,
            threshold=round(best_threshold, 4),
            metrics=metrics,
            feature_names=list(FEATURE_COLUMNS),
            baseline_stats=baseline_stats,
            artifact_path=str(artifact_path),
            status="active",
        )
        self._session.add(model_rec)
        self._session.flush()

        self._audit.record(
            actor=actor,
            actor_role=actor_role,
            event_category="ml",
            action="model_trained",
            resource_type="ml_model",
            resource_id=model_rec.model_id,
            outcome="success",
            details={"version": next_version, "metrics": metrics},
        )
        self._session.commit()
        logger.info("ml_model_trained", model_id=model_rec.model_id, version=next_version)
        return TrainingReport(
            model_id=model_rec.model_id,
            model_name=model_name,
            version=next_version,
            threshold=model_rec.threshold,
            train_samples=len(train_idx),
            holdout_samples=len(val_idx),
            metrics=metrics,
        )

    def _get_active_model(self) -> MLModelVersionRecord:
        rec = (
            self._session.execute(
                select(MLModelVersionRecord)
                .where(MLModelVersionRecord.status == "active")
                .order_by(MLModelVersionRecord.version.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
        if rec is None:
            raise ValueError("No active ML model found. Train a model first.")
        return rec

    def score_events(
        self,
        *,
        event_ids: list[str] | None = None,
        create_detections: bool = True,
        actor: str = "system",
        actor_role: str = "system",
    ) -> list[MLScoreResult]:
        """Score stored events using active classifier + IsolationForest and SHAP explainability."""
        model_rec = self._get_active_model()
        bundle = joblib.load(model_rec.artifact_path)
        rf: RandomForestClassifier = bundle["classifier"]
        iso: IsolationForest = bundle["anomaly_detector"]

        stmt = select(EventRecord).order_by(EventRecord.timestamp.asc())
        if event_ids:
            stmt = stmt.where(EventRecord.event_id.in_(event_ids))
        events = list(self._session.execute(stmt).scalars().all())
        if not events:
            return []

        df = extract_feature_dataframe(_events_to_dicts(events))
        x_mat = df[list(FEATURE_COLUMNS)].to_numpy(dtype=float)

        probs = rf.predict_proba(x_mat)[:, 1] if rf.n_classes_ == 2 else np.zeros(len(x_mat))
        raw_anom = -iso.decision_function(x_mat)
        anom_scores = np.clip((raw_anom + 0.5), 0.0, 1.0)

        explainer = shap.TreeExplainer(rf)
        pos_shap = _extract_positive_shap(explainer, x_mat)

        existing_ml_dets = set(
            self._session.execute(
                select(DetectionRecord.event_id).where(DetectionRecord.detector_type == "ml")
            )
            .scalars()
            .all()
        )

        results: list[MLScoreResult] = []
        for idx, row in df.iterrows():
            prob = float(probs[idx])
            anom = float(anom_scores[idx])
            combined = round(100.0 * (0.7 * prob + 0.3 * anom), 2)
            pred_mal = prob >= model_rec.threshold

            shap_row = pos_shap[idx]
            ranked = sorted(
                zip(FEATURE_COLUMNS, x_mat[idx], shap_row, strict=True),
                key=lambda item: abs(float(item[2])),
                reverse=True,
            )[:3]
            attributions = [
                FeatureAttribution(
                    feature=feat,
                    value=float(val),
                    shap_contribution=round(float(contrib), 4),
                )
                for feat, val, contrib in ranked
            ]

            ev_id = str(row["event_id"])
            if create_detections and pred_mal and ev_id not in existing_ml_dets:
                sev = "high" if combined >= 75 else "medium"
                self._session.add(
                    DetectionRecord(
                        event_id=ev_id,
                        rule_id=f"sx-ml-v{model_rec.version}",
                        rule_title=f"ML Risk & Anomaly Detection ({model_rec.model_name})",
                        detector_type="ml",
                        score=combined,
                        confidence=round(prob, 4),
                        severity_label=sev,
                        mitre_techniques=[],
                        matched_fields={
                            "top_attributions": [a.model_dump() for a in attributions],
                            "anomaly_score": round(anom, 4),
                        },
                    )
                )
                existing_ml_dets.add(ev_id)

            results.append(
                MLScoreResult(
                    event_id=ev_id,
                    model_id=model_rec.model_id,
                    model_version=model_rec.version,
                    attack_probability=round(prob, 4),
                    anomaly_score=round(anom, 4),
                    combined_risk_score=combined,
                    predicted_malicious=pred_mal,
                    top_attributions=attributions,
                )
            )

        if create_detections:
            self._audit.record(
                actor=actor,
                actor_role=actor_role,
                event_category="ml",
                action="ml_scoring_completed",
                resource_type="ml_model",
                resource_id=model_rec.model_id,
                outcome="success",
                details={"scored_events": len(results)},
            )
        self._session.commit()
        return results

    def check_drift(self, *, psi_threshold: float = 0.25) -> DriftReport:
        """Compute Population Stability Index (PSI) on stored events vs active model baseline."""
        model_rec = self._get_active_model()
        events = list(
            self._session.execute(select(EventRecord).order_by(EventRecord.timestamp.asc()))
            .scalars()
            .all()
        )
        if not events:
            return DriftReport(
                model_id=model_rec.model_id,
                model_version=model_rec.version,
                evaluated_samples=0,
                overall_max_psi=0.0,
                drift_detected=False,
                features=[],
            )

        df = extract_feature_dataframe(_events_to_dicts(events))
        feature_stats: list[FeatureDriftStat] = []
        max_psi = 0.0
        for feat in FEATURE_COLUMNS:
            base = model_rec.baseline_stats.get(feat, {})
            vals = df[feat].to_numpy(dtype=float)
            psi = _compute_psi(
                base.get("bin_probs", []),
                vals,
                base.get("bin_edges", [0.0, 1.0]),
            )
            mean_shift = abs(float(np.mean(vals)) - float(base.get("mean", 0.0))) / float(
                base.get("std", 1.0)
            )
            drifted = psi >= psi_threshold
            max_psi = max(max_psi, psi)
            feature_stats.append(
                FeatureDriftStat(
                    feature=feat,
                    psi=round(psi, 4),
                    mean_shift_z=round(mean_shift, 4),
                    drifted=drifted,
                )
            )

        return DriftReport(
            model_id=model_rec.model_id,
            model_version=model_rec.version,
            evaluated_samples=len(df),
            overall_max_psi=round(max_psi, 4),
            drift_detected=max_psi >= psi_threshold,
            features=feature_stats,
        )
