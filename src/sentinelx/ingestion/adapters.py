"""Multi-format telemetry ingestion adapters for CSV, JSON/NDJSON, and Zeek logs."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

_CSV_FIELD_ALIASES: dict[str, str] = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "ts": "timestamp",
    "source": "source",
    "source_type": "source_type",
    "event_type": "event_type",
    "label": "event_type",
    "attack_cat": "event_type",
    "severity": "severity",
    "src_ip": "src_ip",
    "src ip": "src_ip",
    "saddr": "src_ip",
    "source ip": "src_ip",
    "dst_ip": "dst_ip",
    "dst ip": "dst_ip",
    "daddr": "dst_ip",
    "destination ip": "dst_ip",
    "src_port": "src_port",
    "src port": "src_port",
    "sport": "src_port",
    "source port": "src_port",
    "dst_port": "dst_port",
    "dst port": "dst_port",
    "dport": "dst_port",
    "destination port": "dst_port",
    "protocol": "protocol",
    "proto": "protocol",
    "user": "user",
    "username": "user",
    "host": "host",
    "hostname": "host",
    "process_name": "process_name",
    "process": "process_name",
    "domain": "domain",
    "query": "domain",
    "file_hash": "file_hash",
    "action": "action",
    "raw_reference": "raw_reference",
}

_ZEEK_LOG_EVENT_TYPES: dict[str, str] = {
    "conn": "network_flow",
    "dns": "dns_query",
    "http": "http_request",
    "ssh": "auth_success",
    "ssl": "network_flow",
    "notice": "security_finding",
}


def parse_json_events(content: str) -> list[Any]:
    """Parse JSON object, JSON array, or NDJSON text into raw items (preserving bad lines)."""
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return parsed
            if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
                return parsed["events"]
            return [parsed]
        except json.JSONDecodeError:
            pass

    items: list[Any] = []
    for line in stripped.splitlines():
        line_str = line.strip()
        if not line_str:
            continue
        try:
            items.append(json.loads(line_str))
        except json.JSONDecodeError as exc:
            items.append({"_malformed_json": line_str, "_parse_error": str(exc)})
    return items


def parse_csv_events(
    content: str,
    *,
    default_source: str = "csv_adapter",
    default_source_type: str = "csv",
) -> list[dict[str, Any]]:
    """Parse CSV telemetry (including CIC-IDS2017/UNSW-NB15 style columns) into raw dicts."""
    reader = csv.DictReader(io.StringIO(content.strip()))
    if not reader.fieldnames:
        return []

    events: list[dict[str, Any]] = []
    for idx, row in enumerate(reader, start=1):
        mapped: dict[str, Any] = {
            "source": default_source,
            "source_type": default_source_type,
            "action": "observed",
            "raw_reference": f"csv:row:{idx}",
        }
        extras: dict[str, Any] = {}
        for raw_key, raw_val in row.items():
            if raw_key is None:
                continue
            norm_key = raw_key.strip().lower()
            val = raw_val.strip() if isinstance(raw_val, str) else raw_val
            if val == "" or val is None:
                continue
            canonical_key = _CSV_FIELD_ALIASES.get(norm_key)
            if canonical_key:
                if canonical_key in {"src_port", "dst_port"}:
                    try:
                        mapped[canonical_key] = int(float(val))
                    except ValueError:
                        extras[raw_key.strip()] = val
                elif canonical_key == "event_type":
                    lowered = str(val).lower()
                    mapped["event_type"] = "network_flow" if lowered == "benign" else lowered
                    if lowered != "benign":
                        mapped.setdefault("severity", "medium")
                        mapped.setdefault("labels", [lowered])
                    else:
                        mapped.setdefault("severity", "informational")
                        mapped.setdefault("labels", ["benign"])
                else:
                    mapped[canonical_key] = val
            else:
                extras[raw_key.strip()] = val
        mapped.setdefault("event_type", "network_flow")
        mapped.setdefault("severity", "informational")
        mapped.update(extras)
        events.append(mapped)
    return events


def _zeek_ts_to_iso(raw_ts: Any) -> Any:
    try:
        epoch = float(raw_ts)
        return datetime.fromtimestamp(epoch, tz=UTC).isoformat()
    except (TypeError, ValueError):
        return raw_ts


def _zeek_row_to_event(row: dict[str, Any], log_kind: str, line_no: int) -> dict[str, Any]:
    event_type = _ZEEK_LOG_EVENT_TYPES.get(log_kind, "network_flow")
    raw_ts = row.get("ts") or row.get("timestamp")
    event: dict[str, Any] = {
        "timestamp": _zeek_ts_to_iso(raw_ts),
        "source": f"zeek:{log_kind}",
        "source_type": "zeek",
        "event_type": event_type,
        "severity": "medium" if log_kind == "notice" else "informational",
        "src_ip": row.get("id.orig_h") or row.get("src_ip"),
        "dst_ip": row.get("id.resp_h") or row.get("dst_ip"),
        "src_port": row.get("id.orig_p") or row.get("src_port"),
        "dst_port": row.get("id.resp_p") or row.get("dst_port"),
        "protocol": row.get("proto") or row.get("protocol"),
        "domain": row.get("query") or row.get("host"),
        "user": row.get("user"),
        "action": row.get("conn_state") or row.get("method") or "observed",
        "raw_reference": f"zeek:{log_kind}:uid={row.get('uid', line_no)}",
    }
    known_keys = {
        "ts",
        "timestamp",
        "id.orig_h",
        "id.resp_h",
        "id.orig_p",
        "id.resp_p",
        "proto",
        "query",
        "user",
    }
    for k, v in row.items():
        if k not in known_keys and v is not None:
            event[k] = v
    return {k: v for k, v in event.items() if v is not None}


def parse_zeek_log(content: str, *, log_name: str = "conn.log") -> list[dict[str, Any]]:
    """Parse Zeek TSV (with #fields header) or Zeek JSON lines into raw event dicts."""
    stripped = content.strip()
    if not stripped:
        return []

    log_kind = log_name.split(".")[0].lower()
    lines = stripped.splitlines()

    # Check if Zeek JSON lines
    if lines[0].lstrip().startswith("{"):
        parsed = parse_json_events(stripped)
        return [
            _zeek_row_to_event(item, log_kind, idx) if isinstance(item, dict) else item
            for idx, item in enumerate(parsed, start=1)
        ]

    separator = "\t"
    unset_field = "-"
    fields: list[str] = []
    events: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    sep_spec = parts[1].strip()
                    separator = "\t" if sep_spec == r"\x09" else sep_spec
            elif line.startswith("#unset_field"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    unset_field = parts[1].strip()
            elif line.startswith("#path"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    log_kind = parts[1].strip().lower()
            elif line.startswith("#fields"):
                fields = line.split(separator)[1:]
            continue

        if not fields:
            events.append({"_zeek_error": "missing #fields header", "_raw_line": line})
            continue

        values = line.split(separator)
        row: dict[str, Any] = {}
        for col, raw_val in zip(fields, values, strict=False):
            val: Any = None if raw_val == unset_field else raw_val
            if val is not None and col in {"id.orig_p", "id.resp_p"}:
                try:
                    val = int(val)
                except ValueError:
                    pass
            row[col] = val
        events.append(_zeek_row_to_event(row, log_kind, idx))

    return events
