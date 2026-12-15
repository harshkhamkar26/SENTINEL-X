"""Reproducible synthetic telemetry generator covering benign and attack scenarios."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

ScenarioName = Literal[
    "normal_traffic",
    "port_scan",
    "brute_force",
    "c2_beacon",
    "canary_deception",
]


class SyntheticEventGenerator:
    """Seeded generator producing safe synthetic security events."""

    def __init__(
        self,
        *,
        seed: int = 42,
        base_time: datetime | None = None,
    ) -> None:
        self._rng = random.Random(seed)  # noqa: S311
        self._base_time = (base_time or datetime(2026, 12, 15, 10, 0, 0, tzinfo=UTC)).astimezone(
            UTC
        )
        self._counter = 0

    def _next_timestamp(self, offset_seconds: int = 2) -> str:
        self._counter += 1
        ts = self._base_time + timedelta(seconds=self._counter * offset_seconds)
        return ts.isoformat()

    def generate_normal_traffic(self, count: int = 5) -> list[dict[str, Any]]:
        """Generate routine benign HTTPS/DNS/auth telemetry."""
        events: list[dict[str, Any]] = []
        hosts = ["ws-eng-01", "ws-eng-02", "ws-fin-04"]
        users = ["alice", "bob", "carol"]
        domains = ["docs.python.org", "github.com", "pypi.org"]
        for i in range(count):
            host = self._rng.choice(hosts)
            user = self._rng.choice(users)
            domain = self._rng.choice(domains)
            events.append(
                {
                    "timestamp": self._next_timestamp(3),
                    "source": "zeek-sensor-01",
                    "source_type": "zeek",
                    "event_type": "dns_query" if i % 2 == 0 else "network_flow",
                    "severity": "informational",
                    "src_ip": f"10.10.1.{10 + (i % 15)}",
                    "dst_ip": "192.0.2.53" if i % 2 == 0 else "198.51.100.20",
                    "src_port": 49152 + self._rng.randint(1, 5000),
                    "dst_port": 53 if i % 2 == 0 else 443,
                    "protocol": "UDP" if i % 2 == 0 else "TCP",
                    "user": user,
                    "host": host,
                    "domain": domain,
                    "action": "allowed",
                    "labels": ["synthetic", "benign"],
                    "confidence": 0.95,
                }
            )
        return events

    def generate_port_scan(
        self,
        *,
        src_ip: str = "203.0.113.45",
        dst_ip: str = "10.10.2.15",
        ports: list[int] | None = None,
    ) -> list[dict[str, Any]]:
        """Generate a synthetic TCP port-scan sequence."""
        target_ports = ports or [22, 80, 443, 445, 3389, 8080]
        events: list[dict[str, Any]] = []
        for port in target_ports:
            events.append(
                {
                    "timestamp": self._next_timestamp(1),
                    "source": "suricata-edge-01",
                    "source_type": "ids",
                    "event_type": "port_scan",
                    "severity": "medium",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": 52000 + self._rng.randint(1, 1000),
                    "dst_port": port,
                    "protocol": "TCP",
                    "host": "srv-app-02",
                    "action": "blocked",
                    "labels": ["synthetic", "reconnaissance"],
                    "confidence": 0.88,
                }
            )
        return events

    def generate_brute_force(
        self,
        *,
        src_ip: str = "198.51.100.77",
        dst_ip: str = "10.10.2.10",
        user: str = "svc_deploy",
        failures: int = 4,
    ) -> list[dict[str, Any]]:
        """Generate failed SSH login bursts followed by a suspicious success."""
        events: list[dict[str, Any]] = []
        for _ in range(failures):
            events.append(
                {
                    "timestamp": self._next_timestamp(1),
                    "source": "linux-auth-01",
                    "source_type": "syslog",
                    "event_type": "auth_failure",
                    "severity": "medium",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": 44000 + self._rng.randint(1, 500),
                    "dst_port": 22,
                    "protocol": "TCP",
                    "user": user,
                    "host": "srv-bastion-01",
                    "process_name": "sshd",
                    "action": "failed",
                    "labels": ["synthetic", "credential_access"],
                    "confidence": 0.91,
                }
            )
        events.append(
            {
                "timestamp": self._next_timestamp(2),
                "source": "linux-auth-01",
                "source_type": "syslog",
                "event_type": "auth_success",
                "severity": "high",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": 44555,
                "dst_port": 22,
                "protocol": "TCP",
                "user": user,
                "host": "srv-bastion-01",
                "process_name": "sshd",
                "action": "accepted",
                "labels": ["synthetic", "credential_access", "post_bruteforce"],
                "confidence": 0.93,
            }
        )
        return events

    def generate_c2_beacon(self, count: int = 3) -> list[dict[str, Any]]:
        """Generate periodic synthetic C2 beaconing events."""
        events: list[dict[str, Any]] = []
        for _ in range(count):
            events.append(
                {
                    "timestamp": self._next_timestamp(30),
                    "source": "zeek-sensor-01",
                    "source_type": "zeek",
                    "event_type": "c2_beacon",
                    "severity": "high",
                    "src_ip": "10.10.1.24",
                    "dst_ip": "203.0.113.200",
                    "src_port": 51000 + self._rng.randint(1, 300),
                    "dst_port": 8443,
                    "protocol": "TCP",
                    "user": "bob",
                    "host": "ws-eng-02",
                    "process_name": "updater_tmp.exe",
                    "domain": "telemetry-sync.example.invalid",
                    "action": "observed",
                    "labels": ["synthetic", "command_and_control"],
                    "confidence": 0.86,
                }
            )
        return events

    def generate_canary_deception(self) -> list[dict[str, Any]]:
        """Generate an isolated canary deception signal requiring investigation."""
        return [
            {
                "timestamp": self._next_timestamp(1),
                "source": "canary-decoy-vault",
                "source_type": "deception",
                "event_type": "canary_access",
                "severity": "high",
                "src_ip": "10.10.1.24",
                "dst_ip": "10.10.99.5",
                "src_port": 53120,
                "dst_port": 445,
                "protocol": "TCP",
                "user": "canary_admin_decoy",
                "host": "decoy-fileserver-01",
                "asset_id": "decoy-001",
                "action": "attempted_access",
                "labels": ["synthetic", "deception", "canary"],
                "confidence": 0.99,
                "is_deception": True,
            }
        ]

    def generate_mixed_suite(self) -> list[dict[str, Any]]:
        """Generate a balanced reproducible multi-scenario synthetic telemetry batch."""
        batch: list[dict[str, Any]] = []
        batch.extend(self.generate_normal_traffic(count=4))
        batch.extend(self.generate_port_scan(ports=[22, 80, 443, 3389]))
        batch.extend(self.generate_brute_force(failures=3))
        batch.extend(self.generate_c2_beacon(count=2))
        batch.extend(self.generate_canary_deception())
        return batch
