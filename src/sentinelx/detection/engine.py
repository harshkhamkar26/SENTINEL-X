"""Sigma evaluation, sliding-window correlation, alert grouping, and case/evidence creation."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.core.logging import get_logger
from sentinelx.db.models import (
    AlertDetectionLink,
    AlertRecord,
    CaseRecord,
    DetectionRecord,
    DetectionRuleRecord,
    EventRecord,
    EvidenceRecord,
)
from sentinelx.detection.sigma import (
    BUILTIN_SIGMA_YAML,
    SigmaRule,
    evaluate_sigma_rule,
    parse_sigma_rule,
)

logger = get_logger(__name__)

_LEVEL_TO_SCORE: dict[str, tuple[int, float, float]] = {
    "informational": (1, 20.0, 0.55),
    "low": (2, 35.0, 0.65),
    "medium": (3, 55.0, 0.78),
    "high": (4, 80.0, 0.88),
    "critical": (5, 95.0, 0.94),
}


class DetectionRunSummary(BaseModel):
    """Summary of a detection and correlation pass."""

    events_evaluated: int
    detections_created: int
    alerts_created: int
    alerts_updated: int
    cases_created: int
    cases_updated: int


def _event_to_eval_dict(event: EventRecord) -> dict[str, Any]:
    data: dict[str, Any] = {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "source": event.source,
        "source_type": event.source_type,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "protocol": event.protocol,
        "user": event.user,
        "host": event.host,
        "process_name": event.process_name,
        "domain": event.domain,
        "file_hash": event.file_hash,
        "asset_id": event.asset_id,
        "action": event.action,
        "severity": event.severity,
        "severity_label": event.severity_label,
        "event_type": event.event_type,
        "is_deception": event.is_deception,
        "injection_suspected": event.injection_suspected,
        "labels": event.labels,
    }
    if isinstance(event.untrusted_payload, dict):
        for k, v in event.untrusted_payload.items():
            data.setdefault(k, v)
    return data


def _record_to_sigma_rule(rec: DetectionRuleRecord) -> SigmaRule:
    return SigmaRule(
        rule_id=rec.rule_id,
        title=rec.title,
        status=rec.status,
        level=rec.level,
        author=rec.author,
        description=rec.description,
        logsource=rec.logsource,
        detection=rec.detection,
        mitre_techniques=list(rec.mitre_techniques),
        yaml_content=rec.yaml_content,
    )


class DetectionEngineService:
    """Runs Sigma rules and multi-event correlation to create Alerts, Cases, and Evidence."""

    def __init__(self, session: Session, audit_service: AuditService | None = None) -> None:
        self._session = session
        self._audit = audit_service or AuditService(session)

    def ensure_builtin_rules(self) -> int:
        """Seed built-in Sigma rules if they do not exist yet."""
        added = 0
        for yaml_text in BUILTIN_SIGMA_YAML:
            parsed = parse_sigma_rule(yaml_text)
            exists = self._session.execute(
                select(DetectionRuleRecord.rule_id).where(
                    DetectionRuleRecord.rule_id == parsed.rule_id
                )
            ).scalar_one_or_none()
            if exists is None:
                self._session.add(
                    DetectionRuleRecord(
                        rule_id=parsed.rule_id,
                        title=parsed.title,
                        status=parsed.status,
                        level=parsed.level,
                        author=parsed.author,
                        description=parsed.description,
                        logsource=parsed.logsource,
                        detection=parsed.detection,
                        mitre_techniques=parsed.mitre_techniques,
                        enabled=True,
                        version=1,
                        yaml_content=parsed.yaml_content,
                    )
                )
                added += 1
        if added:
            self._session.flush()
        return added

    def register_sigma_rule(
        self,
        yaml_text: str,
        *,
        actor: str,
        actor_role: str,
        enabled: bool = True,
    ) -> DetectionRuleRecord:
        """Validate and register or update a versioned Sigma YAML rule."""
        parsed = parse_sigma_rule(yaml_text)
        existing = self._session.execute(
            select(DetectionRuleRecord).where(DetectionRuleRecord.rule_id == parsed.rule_id)
        ).scalar_one_or_none()

        if existing is None:
            record = DetectionRuleRecord(
                rule_id=parsed.rule_id,
                title=parsed.title,
                status=parsed.status,
                level=parsed.level,
                author=parsed.author,
                description=parsed.description,
                logsource=parsed.logsource,
                detection=parsed.detection,
                mitre_techniques=parsed.mitre_techniques,
                enabled=enabled,
                version=1,
                yaml_content=parsed.yaml_content,
            )
            self._session.add(record)
            action = "rule_created"
        else:
            existing.title = parsed.title
            existing.status = parsed.status
            existing.level = parsed.level
            existing.author = parsed.author
            existing.description = parsed.description
            existing.logsource = parsed.logsource
            existing.detection = parsed.detection
            existing.mitre_techniques = parsed.mitre_techniques
            existing.enabled = enabled
            existing.version += 1
            existing.yaml_content = parsed.yaml_content
            record = existing
            action = "rule_updated"

        self._session.flush()
        self._audit.record(
            actor=actor,
            actor_role=actor_role,
            event_category="detection",
            action=action,
            resource_type="detection_rule",
            resource_id=record.rule_id,
            outcome="success",
            details={"version": record.version, "level": record.level},
        )
        self._session.commit()
        return record

    def run_detection(
        self,
        *,
        event_ids: list[str] | None = None,
        actor: str = "system",
        actor_role: str = "system",
    ) -> DetectionRunSummary:
        """Evaluate enabled Sigma rules and correlation patterns across events."""
        self.ensure_builtin_rules()
        rules = [
            _record_to_sigma_rule(rec)
            for rec in self._session.execute(
                select(DetectionRuleRecord).where(DetectionRuleRecord.enabled.is_(True))
            )
            .scalars()
            .all()
        ]

        stmt = select(EventRecord).order_by(EventRecord.timestamp.asc())
        if event_ids:
            stmt = stmt.where(EventRecord.event_id.in_(event_ids))
        events = list(self._session.execute(stmt).scalars().all())

        existing_pairs = set(
            self._session.execute(select(DetectionRecord.event_id, DetectionRecord.rule_id)).all()
        )

        new_detections: list[tuple[DetectionRecord, EventRecord]] = []
        for ev in events:
            ev_dict = _event_to_eval_dict(ev)
            for rule in rules:
                if (ev.event_id, rule.rule_id) in existing_pairs:
                    continue
                matched, matched_fields = evaluate_sigma_rule(rule, ev_dict)
                if not matched:
                    continue
                _, score, conf = _LEVEL_TO_SCORE.get(rule.level, (3, 55.0, 0.75))
                det_type = "deception" if ev.is_deception else "sigma"
                det = DetectionRecord(
                    event_id=ev.event_id,
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    detector_type=det_type,
                    score=score,
                    confidence=conf,
                    severity_label=rule.level,
                    mitre_techniques=rule.mitre_techniques,
                    matched_fields=matched_fields,
                )
                self._session.add(det)
                self._session.flush()
                existing_pairs.add((ev.event_id, rule.rule_id))
                new_detections.append((det, ev))

        # Sliding-window multi-event correlation
        new_detections.extend(self._run_correlation(events, existing_pairs))

        alerts_created = 0
        alerts_updated = 0
        cases_created = 0
        cases_updated = 0

        for det, ev in new_detections:
            a_created, c_created, c_updated = self._attach_detection_to_alert_and_case(det, ev)
            if a_created:
                alerts_created += 1
            else:
                alerts_updated += 1
            cases_created += c_created
            cases_updated += c_updated

        if new_detections:
            self._audit.record(
                actor=actor,
                actor_role=actor_role,
                event_category="detection",
                action="detection_run_completed",
                resource_type="detection_batch",
                resource_id=f"events:{len(events)}",
                outcome="success",
                details={
                    "events_evaluated": len(events),
                    "detections_created": len(new_detections),
                    "alerts_created": alerts_created,
                    "cases_created": cases_created,
                },
            )

        self._session.commit()
        logger.info(
            "detection_run_completed",
            events_evaluated=len(events),
            detections_created=len(new_detections),
            alerts_created=alerts_created,
            cases_created=cases_created,
        )
        return DetectionRunSummary(
            events_evaluated=len(events),
            detections_created=len(new_detections),
            alerts_created=alerts_created,
            alerts_updated=alerts_updated,
            cases_created=cases_created,
            cases_updated=cases_updated,
        )

    def _run_correlation(
        self,
        events: list[EventRecord],
        existing_pairs: set[tuple[str, str]],
    ) -> list[tuple[DetectionRecord, EventRecord]]:
        correlated: list[tuple[DetectionRecord, EventRecord]] = []
        window = timedelta(minutes=5)

        # 1. Port-scan campaign (>=3 distinct destination ports from same src_ip within 5 min)
        scans_by_src: dict[str, list[EventRecord]] = defaultdict(list)
        # 2. Brute-force-to-success (>=2 auth_failure followed by auth_success for same src_ip)
        auth_by_src: dict[str, list[EventRecord]] = defaultdict(list)

        for ev in events:
            if ev.src_ip and ev.event_type == "port_scan":
                scans_by_src[ev.src_ip].append(ev)
            if ev.src_ip and ev.event_type in {"auth_failure", "brute_force", "auth_success"}:
                auth_by_src[ev.src_ip].append(ev)

        for src_ip, scan_events in scans_by_src.items():
            ports = {e.dst_port for e in scan_events if e.dst_port is not None}
            anchor = scan_events[-1]
            span_ok = (anchor.timestamp - scan_events[0].timestamp) <= window
            if (
                len(ports) >= 3
                and span_ok
                and (anchor.event_id, "sx-corr-001") not in existing_pairs
            ):
                det = DetectionRecord(
                    event_id=anchor.event_id,
                    rule_id="sx-corr-001",
                    rule_title=f"Correlated Port Scan Campaign from {src_ip}",
                    detector_type="correlation",
                    score=78.0,
                    confidence=0.9,
                    severity_label="high",
                    mitre_techniques=["T1046"],
                    matched_fields={"src_ip": src_ip, "distinct_ports": sorted(ports)},
                )
                self._session.add(det)
                self._session.flush()
                existing_pairs.add((anchor.event_id, "sx-corr-001"))
                correlated.append((det, anchor))

        for src_ip, auth_events in auth_by_src.items():
            failures = [e for e in auth_events if e.event_type in {"auth_failure", "brute_force"}]
            successes = [e for e in auth_events if e.event_type == "auth_success"]
            if failures and successes and len(failures) >= 2:
                anchor = successes[-1]
                if (
                    anchor.timestamp >= failures[0].timestamp
                    and (anchor.timestamp - failures[0].timestamp) <= window
                    and (anchor.event_id, "sx-corr-002") not in existing_pairs
                ):
                    det = DetectionRecord(
                        event_id=anchor.event_id,
                        rule_id="sx-corr-002",
                        rule_title=f"Brute-Force Followed by Login Success ({src_ip})",
                        detector_type="correlation",
                        score=92.0,
                        confidence=0.94,
                        severity_label="critical",
                        mitre_techniques=["T1110", "T1078"],
                        matched_fields={
                            "src_ip": src_ip,
                            "user": anchor.user,
                            "failure_count": len(failures),
                        },
                    )
                    self._session.add(det)
                    self._session.flush()
                    existing_pairs.add((anchor.event_id, "sx-corr-002"))
                    correlated.append((det, anchor))

        return correlated

    def _attach_detection_to_alert_and_case(
        self,
        det: DetectionRecord,
        ev: EventRecord,
    ) -> tuple[bool, int, int]:
        primary_entity = ev.src_ip or ev.host or ev.user or ev.source
        corr_key = f"{primary_entity}|{det.rule_id}"
        sev_id, _, _ = _LEVEL_TO_SCORE.get(det.severity_label, (3, 55.0, 0.75))

        alert = self._session.execute(
            select(AlertRecord).where(
                AlertRecord.correlation_key == corr_key,
                AlertRecord.status.in_(["open", "triaged", "investigating"]),
            )
        ).scalar_one_or_none()

        alert_created = False
        cases_created = 0
        cases_updated = 0

        if alert is None:
            alert_created = True
            case = self._find_or_create_case(primary_entity, det, ev)
            if case[1]:
                cases_created = 1
            else:
                cases_updated = 1
            case_obj = case[0]
            alert = AlertRecord(
                title=f"{det.rule_title} ({primary_entity})",
                severity_label=det.severity_label,
                severity_id=sev_id,
                confidence=det.confidence,
                status="open",
                case_id=case_obj.case_id,
                correlation_key=corr_key,
                entity_summary={
                    "primary_entity": primary_entity,
                    "src_ip": ev.src_ip,
                    "dst_ip": ev.dst_ip,
                    "user": ev.user,
                    "host": ev.host,
                },
                mitre_techniques=list(det.mitre_techniques),
                detection_count=1,
            )
            self._session.add(alert)
            self._session.flush()
            case_obj.alert_count += 1
        else:
            alert.detection_count += 1
            if sev_id > alert.severity_id:
                alert.severity_id = sev_id
                alert.severity_label = det.severity_label
            alert.confidence = max(alert.confidence, det.confidence)
            merged_techs = sorted(set(alert.mitre_techniques) | set(det.mitre_techniques))
            alert.mitre_techniques = merged_techs
            if alert.case_id:
                case_obj = self._session.get(CaseRecord, alert.case_id)
                if case_obj is not None:
                    case_obj.mitre_techniques = sorted(
                        set(case_obj.mitre_techniques) | set(det.mitre_techniques)
                    )
                    case_obj.risk_score = max(case_obj.risk_score, det.score)
                    cases_updated = 1

        self._session.add(
            AlertDetectionLink(alert_id=alert.alert_id, detection_id=det.detection_id)
        )
        if alert.case_id:
            self._session.add(
                EvidenceRecord(
                    case_id=alert.case_id,
                    event_id=ev.event_id,
                    detection_id=det.detection_id,
                    evidence_type=det.detector_type,
                    summary=f"{det.rule_title} on event {ev.event_id} ({ev.event_type})",
                    source=ev.source,
                    raw_reference=ev.raw_reference,
                    verified=True,
                )
            )
        self._session.flush()
        return alert_created, cases_created, cases_updated

    def _find_or_create_case(
        self,
        primary_entity: str,
        det: DetectionRecord,
        ev: EventRecord,
    ) -> tuple[CaseRecord, bool]:
        existing_cases = (
            self._session.execute(
                select(CaseRecord).where(CaseRecord.status.in_(["open", "investigating"]))
            )
            .scalars()
            .all()
        )
        for candidate in existing_cases:
            if primary_entity in candidate.title:
                candidate.mitre_techniques = sorted(
                    set(candidate.mitre_techniques) | set(det.mitre_techniques)
                )
                candidate.risk_score = max(candidate.risk_score, det.score)
                if (
                    _LEVEL_TO_SCORE.get(det.severity_label, (3, 0, 0))[0]
                    > _LEVEL_TO_SCORE.get(candidate.severity_label, (3, 0, 0))[0]
                ):
                    candidate.severity_label = det.severity_label
                    candidate.priority = det.severity_label
                return candidate, False

        case = CaseRecord(
            title=f"Incident Investigation — {primary_entity}",
            status="open",
            priority=det.severity_label,
            severity_label=det.severity_label,
            risk_score=det.score,
            alert_count=0,
            mitre_techniques=list(det.mitre_techniques),
            summary=f"Auto-correlated from {det.rule_title} (source={ev.source}).",
        )
        self._session.add(case)
        self._session.flush()
        self._audit.record(
            actor="system",
            actor_role="system",
            event_category="case",
            action="case_created",
            resource_type="case",
            resource_id=case.case_id,
            outcome="success",
            details={"title": case.title, "severity": case.severity_label},
        )
        return case, True
