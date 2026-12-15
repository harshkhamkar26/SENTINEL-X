"""Threat intelligence enrichment distinguishing verified vs unverified intel."""

from __future__ import annotations

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.db.models import ThreatIntelRecord

MITRE_TECHNIQUE_CATALOG: dict[str, dict[str, str]] = {
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of services running on remote hosts."
        ),
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts.",
    },
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using OSI application layer protocols.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Adversaries may obtain and abuse credentials of existing accounts.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command/script interpreters or prompt payloads.",
    },
    "T1204": {
        "name": "User Execution",
        "tactic": "Execution",
        "description": (
            "An adversary may rely upon specific actions by a user or tmp binary launch."
        ),
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": (
            "Adversaries may use valid accounts to log into a remote service such as SSH."
        ),
    },
}

DEFAULT_INDICATORS: tuple[dict, ...] = (
    {
        "indicator_type": "ip",
        "indicator_value": "203.0.113.200",
        "verdict": "malicious",
        "verified": True,
        "source": "sentinelx-curated-lab-feed",
        "confidence": 0.92,
        "mitre_techniques": ["T1071"],
        "notes": "Verified synthetic C2 lab indicator (RFC 5737 documentation range).",
    },
    {
        "indicator_type": "domain",
        "indicator_value": "telemetry-sync.example.invalid",
        "verdict": "malicious",
        "verified": True,
        "source": "sentinelx-curated-lab-feed",
        "confidence": 0.90,
        "mitre_techniques": ["T1071"],
        "notes": "Verified synthetic C2 domain indicator.",
    },
    {
        "indicator_type": "ip",
        "indicator_value": "198.51.100.77",
        "verdict": "suspicious",
        "verified": False,
        "source": "unverified-community-osint",
        "confidence": 0.55,
        "mitre_techniques": ["T1110"],
        "notes": "Unverified external feed claim; requires local evidence corroboration.",
    },
    {
        "indicator_type": "ip",
        "indicator_value": "203.0.113.45",
        "verdict": "suspicious",
        "verified": False,
        "source": "unverified-scanner-feed",
        "confidence": 0.60,
        "mitre_techniques": ["T1046"],
        "notes": "Unverified external scanner claim.",
    },
)


class IntelMatch(BaseModel):
    """Threat intelligence match separated by verification status."""

    indicator_type: str
    indicator_value: str
    verdict: str
    verified: bool
    source: str
    confidence: float
    mitre_techniques: list[str]
    notes: str


class ThreatIntelService:
    """Enriches observable indicators and maps MITRE ATT&CK metadata."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def ensure_default_indicators(self) -> None:
        """Seed curated lab threat intelligence indicators if not present."""
        added = 0
        for item in DEFAULT_INDICATORS:
            exists = self._session.execute(
                select(ThreatIntelRecord.ioc_id).where(
                    ThreatIntelRecord.indicator_value == item["indicator_value"]
                )
            ).scalar_one_or_none()
            if exists is None:
                self._session.add(ThreatIntelRecord(**item))
                added += 1
        if added:
            self._session.flush()

    def lookup_observables(self, values: list[str]) -> tuple[list[IntelMatch], list[IntelMatch]]:
        """Return (verified_matches, unverified_claims) for given observables."""
        self.ensure_default_indicators()
        cleaned = [v.strip() for v in values if v and v.strip()]
        if not cleaned:
            return [], []

        rows = (
            self._session.execute(
                select(ThreatIntelRecord).where(ThreatIntelRecord.indicator_value.in_(cleaned))
            )
            .scalars()
            .all()
        )
        verified: list[IntelMatch] = []
        unverified: list[IntelMatch] = []
        for r in rows:
            match = IntelMatch(
                indicator_type=r.indicator_type,
                indicator_value=r.indicator_value,
                verdict=r.verdict,
                verified=r.verified,
                source=r.source,
                confidence=r.confidence,
                mitre_techniques=list(r.mitre_techniques),
                notes=r.notes,
            )
            if r.verified:
                verified.append(match)
            else:
                unverified.append(match)
        return verified, unverified

    @staticmethod
    def describe_techniques(technique_ids: list[str]) -> list[dict[str, str]]:
        """Return MITRE ATT&CK metadata for known technique IDs."""
        return [
            {"technique_id": tid, **MITRE_TECHNIQUE_CATALOG[tid]}
            for tid in sorted(set(technique_ids))
            if tid in MITRE_TECHNIQUE_CATALOG
        ]
