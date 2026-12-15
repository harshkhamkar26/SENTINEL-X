"""Unit tests for CSV, JSON/NDJSON, Zeek log adapters, and Sigma rule evaluation."""

from __future__ import annotations

from sentinelx.detection.sigma import BUILTIN_SIGMA_YAML, evaluate_sigma_rule, parse_sigma_rule
from sentinelx.ingestion.adapters import parse_csv_events, parse_json_events, parse_zeek_log


def test_parse_csv_events_normalizes_flow_columns() -> None:
    csv_text = (
        "Timestamp,Src IP,Dst IP,Src Port,Dst Port,Protocol,Label\n"
        "2026-12-15T10:00:00Z,10.0.0.5,192.168.1.10,51000,443,TCP,BENIGN\n"
        "2026-12-15T10:00:05Z,203.0.113.5,10.0.0.2,52001,22,TCP,port_scan\n"
    )
    rows = parse_csv_events(csv_text)
    assert len(rows) == 2
    assert rows[0]["event_type"] == "network_flow"
    assert rows[0]["severity"] == "informational"
    assert rows[1]["event_type"] == "port_scan"
    assert rows[1]["dst_port"] == 22


def test_parse_zeek_tsv_and_json_logs() -> None:
    zeek_tsv = (
        "#separator \\x09\n"
        "#unset_field\t-\n"
        "#path\tdns\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\n"
        "1765792800.0\tC123\t10.10.1.5\t53100\t8.8.8.8\t53\tudp\tevil.example.invalid\n"
    )
    rows = parse_zeek_log(zeek_tsv, log_name="dns.log")
    assert len(rows) == 1
    assert rows[0]["event_type"] == "dns_query"
    assert rows[0]["src_ip"] == "10.10.1.5"
    assert rows[0]["domain"] == "evil.example.invalid"

    ndjson = (
        '{"timestamp":"2026-12-15T10:00:00Z","source":"s",'
        '"source_type":"json","event_type":"network_flow"}\n{broken'
    )
    json_rows = parse_json_events(ndjson)
    assert len(json_rows) == 2
    assert "_malformed_json" in json_rows[1]


def test_sigma_rules_parse_and_match_modifiers() -> None:
    rules = [parse_sigma_rule(yml) for yml in BUILTIN_SIGMA_YAML]
    assert len(rules) == 6
    assert "T1046" in rules[0].mitre_techniques

    matched, _ = evaluate_sigma_rule(rules[5], {"process_name": "C:\\Temp\\payload_tmp.exe"})
    assert matched is True

    not_matched, _ = evaluate_sigma_rule(rules[5], {"process_name": "svchost.exe"})
    assert not_matched is False
