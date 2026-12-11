from types import SimpleNamespace

import pandas as pd

from dashboard import SOC


def test_incident_causes_map_to_the_gate_that_checks_them():
    assert SOC.incident_gate("HASH_MISMATCH") == "Gate 1"
    assert SOC.incident_gate("DBI_INVALID") == "Gate 1"
    assert SOC.incident_gate("EXPIRED_TTL") == "Gate 1"
    assert SOC.incident_gate("GATE2_NONCE_INVALID_OR_REPLAYED") == "Gate 2"
    assert SOC.incident_gate("BCE_VIOLATION") == "BCE · Pre-gate"


def test_known_incident_causes_have_an_explicit_attack_mapping_or_reason():
    causes = [
        "BCE_VIOLATION",
        *SOC.GATE1_CAUSES,
        *(f"GATE2_{reason}" for reason in SOC.GATE2_ATTACK_TECHNIQUES),
        "GATE2_UNCLASSIFIED_FAILURE",
    ]

    for cause in causes:
        technique = SOC.incident_context(cause, "attack_technique")
        assert technique
        assert technique != "Not mapped"

    assert "T1565.002" in SOC.incident_context("HASH_MISMATCH", "attack_technique")
    assert "No direct mapping" in SOC.incident_context("DEVICE_QUARANTINED", "attack_technique")


def test_patient_monitoring_summary_uses_recent_presence_without_exposing_vitals():
    now = pd.Timestamp("2026-12-11T12:00:00Z")
    packets = pd.DataFrame({
        "device_name": ["Active monitor", "Inactive monitor"],
        "timestamp": [
            (now - pd.Timedelta(minutes=2)).isoformat(),
            (now - pd.Timedelta(minutes=6)).isoformat(),
        ],
        "patient_data_present": [1, 1],
    })

    flag, rows = SOC.patient_monitoring_summary(
        ["Active monitor", "Inactive monitor", "Unknown monitor"],
        packets,
        now=now,
    )

    assert flag == "Review required"
    assert [row[:2] for row in rows] == [
        ["Active monitor", "Active"],
        ["Inactive monitor", "Not active"],
        ["Unknown monitor", "No evidence"],
    ]


def test_patient_monitoring_summary_supports_legacy_vitals_and_empty_quarantine_list():
    packets = pd.DataFrame({
        "device_name": ["Legacy monitor"],
        "timestamp": ["2026-12-11T11:59:00Z"],
        "heart_rate": [72],
        "body_temp": [None],
    })

    flag, rows = SOC.patient_monitoring_summary(
        ["Legacy monitor"],
        packets,
        now=pd.Timestamp("2026-12-11T12:00:00Z"),
    )

    assert flag == "Review required"
    assert rows[0][1] == "Active"
    assert SOC.patient_monitoring_summary([], packets) == ("Clear", [])


def test_device_trust_counts_recognizes_quarantine_status_variants():
    devices = pd.DataFrame({
        "device_id": ["device-1", "device-2"],
        "device_name": ["Monitor 1", "Monitor 2"],
        "status": ["QUARANTINE", "QUARANTINED"],
    })
    gate2 = pd.DataFrame(columns=["device_id", "result"])

    counts, names = SOC.device_trust_counts(devices, gate2)

    assert counts["Quarantined"] == 2
    assert names == ["Monitor 1", "Monitor 2"]


def test_gate_summaries_use_evidence_and_leave_empty_gates_unreported():
    packets = pd.DataFrame({
        "gate1_pass": [1, 0],
        "timestamp": [
            "2026-12-11T12:00:00+05:30",
            "2026-12-11T12:01:00+05:30",
        ],
    })
    gate2 = pd.DataFrame(columns=["result", "timestamp"])
    gate_events = pd.DataFrame(columns=["gate_number", "result", "event_time", "reason"])

    assert SOC.summarize_gate(1, packets, gate2, gate_events) == {
        "passed": 1,
        "blocked": 1,
        "last_event": "2026-12-11 12:01:00 IST",
    }
    assert SOC.summarize_gate(2, packets, gate2, gate_events) is None
    assert SOC.summarize_gate(3, packets, gate2, gate_events) is None


def test_deviation_buckets_stack_by_hour_and_by_day_for_older_data():
    score_view = pd.DataFrame({
        "recorded_at_ist": pd.to_datetime([
            "2026-12-11 18:05:00",
            "2026-12-11 18:55:00",
            "2026-12-11 18:12:00",
            "2026-12-01 09:00:00",
            "2026-12-01 17:00:00",
        ]),
        "deviation": [
            "MBA_ANOMALY",
            "MBA_ANOMALY",
            "HASH_MISMATCH",
            "DBI_INVALID",
            "DBI_INVALID",
        ],
    })

    buckets = SOC.bucket_deviations(score_view, now=pd.Timestamp("2026-12-11 18:30:00"))

    actual = {
        (row.time_bucket, row.bucket_period, row.deviation): row.deviation_count
        for row in buckets.itertuples()
    }
    assert actual == {
        (pd.Timestamp("2026-12-01"), "day", "DBI_INVALID"): 2,
        (pd.Timestamp("2026-12-11 18:00:00"), "hour", "HASH_MISMATCH"): 1,
        (pd.Timestamp("2026-12-11 18:00:00"), "hour", "MBA_ANOMALY"): 2,
    }


def test_packet_simulation_reports_missing_gate1_consumer(monkeypatch):
    monkeypatch.setattr(
        SOC,
        "query",
        lambda _sql: pd.DataFrame({"packet_count": [4]}),
    )
    monkeypatch.setattr(
        SOC.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    monotonic_values = iter([10.0, 14.0])
    monkeypatch.setattr(SOC.time, "monotonic", lambda: next(monotonic_values))
    monkeypatch.setattr(SOC.time, "sleep", lambda _seconds: None)

    code, output = SOC.run_simulation("tamper", 1)

    assert code == 1
    assert "Gate 1 recorded 0 of 1 packets" in output
    assert "Start the MQTT broker and Gate 1 verifier" in output

