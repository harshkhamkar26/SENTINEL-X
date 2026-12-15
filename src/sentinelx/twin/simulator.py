"""Controlled synthetic Digital Twin modeling assets, services, and blast radius."""

from __future__ import annotations

from typing import Any

import networkx as nx
from pydantic import BaseModel, Field


class TwinAsset(BaseModel):
    """Synthetic infrastructure asset in the Digital Twin."""

    asset_id: str
    asset_type: str
    zone: str
    criticality: float
    services_hosted: list[str] = Field(default_factory=list)
    security_controls: list[str] = Field(default_factory=list)
    exposure: float = 0.5


class TwinSimulationResult(BaseModel):
    """What-if consequence simulation for a proposed defensive action."""

    action_type: str
    target: str
    target_found_in_twin: bool
    affected_assets: list[str]
    affected_services: list[str]
    operational_impact_score: float
    attack_path_disrupted: bool
    residual_risk_reduction: float
    lower_impact_alternatives: list[str]
    notes: list[str]


class DigitalTwinSimulator:
    """Synthetic infrastructure twin isolated from production systems."""

    def __init__(self) -> None:
        self.assets: dict[str, TwinAsset] = {
            "srv-bastion-01": TwinAsset(
                asset_id="srv-bastion-01",
                asset_type="host",
                zone="dmz",
                criticality=0.90,
                services_hosted=["ssh-gateway", "admin-jump"],
                security_controls=["mfa", "sshd-hardened"],
                exposure=0.80,
            ),
            "srv-app-02": TwinAsset(
                asset_id="srv-app-02",
                asset_type="host",
                zone="internal-prod",
                criticality=0.85,
                services_hosted=["billing-api", "customer-portal"],
                security_controls=["waf", "edr-agent"],
                exposure=0.60,
            ),
            "db-core-01": TwinAsset(
                asset_id="db-core-01",
                asset_type="database",
                zone="internal-prod",
                criticality=0.98,
                services_hosted=["core-ledger-db"],
                security_controls=["db-firewall", "iam-tls"],
                exposure=0.25,
            ),
            "ws-eng-01": TwinAsset(
                asset_id="ws-eng-01",
                asset_type="workstation",
                zone="internal-eng",
                criticality=0.45,
                services_hosted=["dev-ide"],
                security_controls=["edr-agent"],
                exposure=0.40,
            ),
            "ws-eng-02": TwinAsset(
                asset_id="ws-eng-02",
                asset_type="workstation",
                zone="internal-eng",
                criticality=0.45,
                services_hosted=["dev-ide"],
                security_controls=["edr-agent"],
                exposure=0.45,
            ),
            "decoy-fileserver-01": TwinAsset(
                asset_id="decoy-fileserver-01",
                asset_type="honeypot",
                zone="deception-vlan",
                criticality=0.10,
                services_hosted=["canary-smb-share"],
                security_controls=["canary-telemetry"],
                exposure=0.15,
            ),
        }
        self.service_users: dict[str, list[str]] = {
            "svc_deploy": ["ssh-gateway", "billing-api"],
            "alice": ["dev-ide"],
            "bob": ["dev-ide"],
        }
        self.dependency_graph = nx.DiGraph()
        for asset_id in self.assets:
            self.dependency_graph.add_node(asset_id)
        # Dependency edges: upstream -> downstream service consumer
        self.dependency_graph.add_edge("srv-bastion-01", "srv-app-02")
        self.dependency_graph.add_edge("srv-app-02", "db-core-01")
        self.dependency_graph.add_edge("ws-eng-01", "srv-bastion-01")
        self.dependency_graph.add_edge("ws-eng-02", "srv-bastion-01")

    def snapshot(self) -> dict[str, Any]:
        """Return synthetic Digital Twin topology metadata."""
        return {
            "asset_count": len(self.assets),
            "assets": [a.model_dump() for a in self.assets.values()],
            "dependencies": [{"from": u, "to": v} for u, v in self.dependency_graph.edges()],
        }

    def simulate_response(
        self,
        *,
        action_type: str,
        target: str,
    ) -> TwinSimulationResult:
        """Simulate operational blast radius and attack disruption for a containment action."""
        if action_type == "create_ticket":
            return TwinSimulationResult(
                action_type=action_type,
                target=target,
                target_found_in_twin=True,
                affected_assets=[],
                affected_services=[],
                operational_impact_score=5.0,
                attack_path_disrupted=False,
                residual_risk_reduction=10.0,
                lower_impact_alternatives=[],
                notes=["Non-disruptive analyst notification ticket."],
            )

        if action_type == "block_ip":
            is_internal = target.startswith("10.") or target.startswith("192.168.")
            impact = 55.0 if is_internal else 12.0
            alts = ["Rate-limit source subnet before full internal block"] if is_internal else []
            return TwinSimulationResult(
                action_type=action_type,
                target=target,
                target_found_in_twin=True,
                affected_assets=["perimeter-fw"],
                affected_services=["external-ingress"] if not is_internal else ["internal-routing"],
                operational_impact_score=impact,
                attack_path_disrupted=True,
                residual_risk_reduction=72.0,
                lower_impact_alternatives=alts,
                notes=[
                    "External IP perimeter block disrupts inbound/outbound C2 or scan path "
                    "with low internal blast radius."
                    if not is_internal
                    else "Internal IP block may disrupt east-west traffic."
                ],
            )

        if action_type == "disable_user":
            services = self.service_users.get(target, [])
            impact = 68.0 if target.startswith("svc_") else 28.0
            alts = (
                [f"Revoke active sessions for '{target}' and enforce MFA rotation"]
                if impact >= 60.0
                else []
            )
            return TwinSimulationResult(
                action_type=action_type,
                target=target,
                target_found_in_twin=target in self.service_users,
                affected_assets=[a for a in self.assets if services],
                affected_services=services,
                operational_impact_score=impact,
                attack_path_disrupted=True,
                residual_risk_reduction=80.0,
                lower_impact_alternatives=alts,
                notes=[
                    f"Disabling '{target}' impacts {len(services)} "
                    f"dependent service(s): {services}."
                ],
            )

        if action_type == "isolate_host":
            asset = self.assets.get(target)
            if asset is None:
                return TwinSimulationResult(
                    action_type=action_type,
                    target=target,
                    target_found_in_twin=False,
                    affected_assets=[target],
                    affected_services=[],
                    operational_impact_score=65.0,
                    attack_path_disrupted=True,
                    residual_risk_reduction=75.0,
                    lower_impact_alternatives=["Verify asset inventory before host isolation"],
                    notes=[
                        "Unknown host in Digital Twin; conservative high-impact score assigned."
                    ],
                )

            downstream = sorted(nx.descendants(self.dependency_graph, target))
            affected_assets = [target, *downstream]
            affected_services: list[str] = []
            for aid in affected_assets:
                if aid in self.assets:
                    affected_services.extend(self.assets[aid].services_hosted)

            impact = round(
                min(98.0, asset.criticality * 65.0 + len(downstream) * 14.0),
                2,
            )
            alts = (
                [
                    "Prefer external attacker IP block (`block_ip`) or targeted process quarantine "
                    "to avoid disrupting downstream services."
                ]
                if impact >= 60.0
                else []
            )
            return TwinSimulationResult(
                action_type=action_type,
                target=target,
                target_found_in_twin=True,
                affected_assets=affected_assets,
                affected_services=sorted(set(affected_services)),
                operational_impact_score=impact,
                attack_path_disrupted=True,
                residual_risk_reduction=90.0,
                lower_impact_alternatives=alts,
                notes=[
                    f"Isolating '{target}' in zone '{asset.zone}' impacts {len(downstream)} "
                    f"downstream asset(s)."
                ],
            )

        return TwinSimulationResult(
            action_type=action_type,
            target=target,
            target_found_in_twin=False,
            affected_assets=[],
            affected_services=[],
            operational_impact_score=100.0,
            attack_path_disrupted=False,
            residual_risk_reduction=0.0,
            lower_impact_alternatives=[],
            notes=["Unrecognized action outside Digital Twin simulation catalog."],
        )
