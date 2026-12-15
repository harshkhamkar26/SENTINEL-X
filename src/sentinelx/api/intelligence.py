"""Phase 6 Predictive Risk, Self-Improvement, Continuous Validation, and Posture APIs."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, require_roles
from sentinelx.db.models import User
from sentinelx.improvement.engine import DetectionImprovementReport, DetectionImprovementService
from sentinelx.posture.engine import (
    ExecutiveReportOut,
    PostureAssessmentService,
    SOCPostureAssessment,
)
from sentinelx.predictive.engine import (
    PredictiveBacktestReport,
    PredictiveRiskReport,
    PredictiveRiskService,
)
from sentinelx.validation.engine import ContinuousValidationService, ValidationCoverageReport

router = APIRouter(prefix="/api/v1", tags=["advanced-intelligence"])


@router.get("/predictive/risk", response_model=PredictiveRiskReport)
def get_predictive_risk(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> PredictiveRiskReport:
    """Forecast elevated-risk entities, exposed attack paths, and uncertainty intervals."""
    return PredictiveRiskService(session).forecast()


@router.get("/predictive/backtest", response_model=PredictiveBacktestReport)
def get_predictive_backtest(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> PredictiveBacktestReport:
    """Evaluate predictive forecaster calibration against a naive baseline on holdout data."""
    return PredictiveRiskService(session).backtest_holdout()


@router.get("/improvement/report", response_model=DetectionImprovementReport)
def get_detection_improvement_report(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> DetectionImprovementReport:
    """Analyze rule precision/FPs and generate unpromoted candidate rule proposals."""
    return DetectionImprovementService(session).generate_report()


@router.post("/validation/run", response_model=ValidationCoverageReport)
def run_continuous_validation(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> ValidationCoverageReport:
    """Replay synthetic scenarios and report MITRE ATT&CK coverage and gaps."""
    return ContinuousValidationService(session).run_validation()


@router.get("/posture/assessment", response_model=SOCPostureAssessment)
def get_posture_assessment(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> SOCPostureAssessment:
    """Compute NIST CSF 2.0 and NIST AI RMF posture scores from platform telemetry."""
    return PostureAssessmentService(session).assess()


@router.get("/reports/executive", response_model=ExecutiveReportOut)
def get_executive_report(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> ExecutiveReportOut:
    """Generate executive SOC operational & governance report."""
    return PostureAssessmentService(session).generate_executive_report()
