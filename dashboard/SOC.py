"""CADS Security Operations Center dashboard."""

import os
import re
import sqlite3
import subprocess
import sys
import time
from html import escape

import altair as alt
import pandas as pd
import streamlit as st

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "cads.db")
SIMULATOR = os.path.join(BASE_DIR, "simulator", "simulator.py")
REFRESH_INTERVAL = 5
IST_TZ = "Asia/Kolkata"
PATIENT_MONITORING_WINDOW = pd.Timedelta(minutes=5)
DATA_MODE = os.environ.get("CADS_DATA_MODE", "SIMULATED").strip().upper()
if DATA_MODE not in {"LIVE", "SIMULATED"}:
    raise ValueError("CADS_DATA_MODE must be either LIVE or SIMULATED")
INCIDENT_STATUSES = ["Open", "Investigating", "Contained", "Resolved", "False positive"]
UNRESOLVED_STATUSES = {"Open", "Investigating", "Contained"}
RESOLVED_STATUSES = {"Resolved", "False positive"}
GATE1_CAUSES = {
    "CSM_INVALID",
    "DEVICE_NOT_REGISTERED",
    "DEVICE_QUARANTINED",
    "DBI_INVALID",
    "EXPIRED_TTL",
    "HASH_MISMATCH",
    "POPC_MISSING",
    "POPC_MALFORMED",
    "MBA_ANOMALY",
}
DEFAULT_INCIDENT_CONTEXT = {
    "attack_technique": "No direct ATT&CK mapping established",
    "description": "Gate 1 rejected a packet after a validation check failed.",
    "recommended_action": "Review the alert details and validate the device and packet source.",
    "automated_action_taken": "Packet rejected at Gate 1; device threat score updated and alert logged.",
}
GATE2_ATTACK_TECHNIQUES = {
    "BAD_SIGNATURE": "Potential: T1036 — Masquerading",
    "CHALLENGE_EXPIRED": "Potential: T1550 — Use Alternate Authentication Material",
    "DEVICE_MISMATCH": "Potential: T1036 — Masquerading",
    "MBA_ANOMALY": "Potential: T1565.002 — Transmitted Data Manipulation",
    "NONCE_INVALID_OR_REPLAYED": "Potential: T1550 — Use Alternate Authentication Material",
    "RESPONSE_OUTSIDE_WINDOW": "Potential: T1550 — Use Alternate Authentication Material",
}
INCIDENT_CONTEXT = {
    "BCE_VIOLATION": {
        "attack_technique": "Potential: T1071 — Application Layer Protocol",
        "description": "A device attempted to connect to a destination outside the network allowlist.",
        "recommended_action": "Review the destination and device; investigate whether the attempt was malicious.",
        "automated_action_taken": "Connection blocked by the BCE allowlist and incident logged.",
    },
    "CSM_INVALID": {
        "attack_technique": "Potential: T1565.002 — Transmitted Data Manipulation",
        "description": "Packet structure or sequencing did not meet the CADS contract.",
        "recommended_action": "Check packet serialization, required fields, and sequence generation.",
    },
    "DEVICE_NOT_REGISTERED": {
        "attack_technique": "No direct mapping — unregistered identity alone does not establish rogue hardware",
        "description": "The packet came from a device absent from the trusted registry.",
        "recommended_action": "Verify the device identity and enroll it through trusted provisioning.",
    },
    "DEVICE_QUARANTINED": {
        "attack_technique": "No direct mapping — quarantine is a policy state, not adversary behavior",
        "description": "The packet came from a device currently marked as quarantined.",
        "recommended_action": "Investigate the device and threat history before re-enrollment.",
    },
    "DBI_INVALID": {
        "attack_technique": "Potential: T1036 — Masquerading",
        "description": "The device-bound signature failed verification against its registered key.",
        "recommended_action": "Verify the registered public key and investigate possible key compromise.",
    },
    "EXPIRED_TTL": {
        "attack_technique": "Potential: T1550 — Use Alternate Authentication Material",
        "description": "The packet arrived after its cryptographic time-to-live expired.",
        "recommended_action": "Check device clock synchronization and investigate stale or replayed packets.",
    },
    "HASH_MISMATCH": {
        "attack_technique": "Potential: T1565.002 — Transmitted Data Manipulation",
        "description": "The payload hash did not match, indicating possible in-transit data modification.",
        "recommended_action": "Inspect the device and network path; verify payload integrity and signing keys.",
    },
    "POPC_MISSING": {
        "attack_technique": "No direct mapping — missing provenance does not prove interception",
        "description": "The packet did not include its required proof-of-path chain.",
        "recommended_action": "Check provenance-chain generation and the device's publishing path.",
    },
    "POPC_MALFORMED": {
        "attack_technique": "No direct mapping — malformed provenance does not prove interception",
        "description": "The packet's proof-of-path chain failed structural validation.",
        "recommended_action": "Validate chain construction and inspect the packet's route metadata.",
    },
    "MBA_ANOMALY": {
        "attack_technique": "Potential: T1565.002 — Transmitted Data Manipulation",
        "description": "Device behavior or sensor values fell outside the configured baseline.",
        "recommended_action": "Check device integrity and sensor calibration before adjusting thresholds.",
    },
}
PACKET_SIMULATION_MODES = {"normal", "tamper", "replay", "bad_sig", "anomaly"}

st.set_page_config(page_title="CADS Security Operations Center", page_icon="C", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap');
:root{--bg0:#0a0d13;--bg1:#0f131b;--bg2:#141922;--border:#232a36;--soft:#1a202b;--hi:#e7eaf0;--mid:#a4adbc;--lo:#5f6a7d;--teal:#2dd4bf;--tdim:#0f4640;--amber:#f0a94e;--adim:#4a3618;--red:#f0546b;--rdim:#4a1622}
*{box-sizing:border-box}html,body,[data-testid="stAppViewContainer"],[data-testid="stHeader"]{background:var(--bg0);color:var(--hi);font-family:Inter,sans-serif}[data-testid="stAppViewContainer"]{background:radial-gradient(900px 360px at 12% -14%,#182333 0%,transparent 64%),var(--bg0)}[data-testid="stHeader"],[data-testid="stToolbar"]{display:none}section.main>div{max-width:1360px;padding-top:1.2rem}h1,h2,h3,p,label,[data-testid="stMarkdownContainer"]{color:var(--hi)!important}h1,h2,h3{font-family:'Space Grotesk',sans-serif}h1{font-size:1.4rem;margin-bottom:0}h2{font-size:1rem}h3{font-size:.86rem}[data-testid="stMetric"]{background:var(--bg1);border:1px solid var(--border);border-radius:10px;padding:13px 15px}[data-testid="stMetricLabel"]{color:var(--lo)!important;font:11px 'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:.05em}[data-testid="stMetricValue"]{color:var(--hi)!important;font-family:'Space Grotesk',sans-serif}[data-baseweb="tab"]{color:var(--lo)!important;font-family:'IBM Plex Mono',monospace}[data-baseweb="tab"][aria-selected="true"]{color:var(--teal)!important;border-bottom:2px solid var(--teal)!important}[data-testid="stDataFrame"]{border:1px solid var(--border)}
.soc-header{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:2px 0 18px;border-bottom:1px solid var(--border);margin-bottom:20px}.brand{display:flex;align-items:center;gap:12px}.brand-mark{width:35px;height:35px;border:1px solid var(--teal);border-radius:8px;display:flex;align-items:center;justify-content:center;color:var(--teal);font:700 15px 'Space Grotesk',sans-serif}.brand-title{font:600 16px 'Space Grotesk',sans-serif}.brand-sub{color:var(--lo);font:11px 'IBM Plex Mono',monospace;margin-top:2px}.live-pill{color:var(--teal);background:var(--tdim);border:1px solid #146357;padding:5px 10px;border-radius:20px;font:11px 'IBM Plex Mono',monospace}.live-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--teal);margin-right:6px}.section-label{color:var(--lo);display:flex;align-items:center;gap:8px;font:11px 'IBM Plex Mono',monospace;letter-spacing:1px;text-transform:uppercase;margin:16px 0 10px}.section-label:after{content:'';height:1px;flex:1;background:var(--soft)}.panel{background:var(--bg1);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-bottom:16px}.panel-title{font:600 14px 'Space Grotesk',sans-serif;margin-bottom:13px}.note{color:var(--lo);font:11px 'IBM Plex Mono',monospace}.gate-pass{color:var(--teal)}.gate-fail{color:var(--red)}.gate-warn{color:var(--amber)}button{font-family:'IBM Plex Mono',monospace!important}
.apk-card{height:100%;min-height:145px;margin-bottom:0;padding:16px 18px}.apk-card-label{color:#7d9bb8;font:600 11px 'IBM Plex Mono',monospace;letter-spacing:.08em;text-transform:uppercase}.apk-card-value{margin-top:8px;color:#f1f5fa;font:700 30px 'Space Grotesk',sans-serif;line-height:1.15}.apk-card-detail{margin-top:8px;color:#9bb2c9;font:13px Inter,sans-serif}.apk-card-footer{margin-top:10px;color:#9bb2c9;font:12px Inter,sans-serif}.apk-status{display:inline-block;margin:2px 5px 2px 0;padding:3px 8px;border-radius:20px;background:#1a2535;color:#d4e4f2;font:600 10px 'IBM Plex Mono',monospace}.apk-status.critical{background:#4a1622;color:#ff9baa}.apk-status.high{background:#4a3618;color:#ffcf8a}.apk-status.medium{background:#263449;color:#a8c8e8}.apk-status.live{background:#0f4640;color:#2dd4bf}.apk-status.simulated{background:#3a2c15;color:#ffcf8a}.apk-progress{height:8px;margin-top:10px;overflow:hidden;border-radius:8px;background:#202b3b}.apk-progress>span{display:block;height:100%;background:#7dd3fc}
.operational-meta{display:flex;justify-content:flex-end;align-items:center;gap:10px;margin:2px 0 12px;color:#9bb2c9;font:11px 'IBM Plex Mono',monospace}.operational-meta .apk-status{margin:0}
.html-table-wrap{overflow-x:auto}.html-table-wrap.scroll-log{max-height:280px;overflow-y:auto}.html-table-wrap.scroll-log .soc-table thead th{position:sticky;top:0;background:var(--bg1);z-index:1}.soc-table{width:100%;border-collapse:collapse;font:12px 'IBM Plex Mono',monospace;color:var(--mid)}.soc-table th{text-align:left;color:var(--lo);font:10px 'IBM Plex Mono',monospace;letter-spacing:.6px;text-transform:uppercase;font-weight:500;padding:0 10px 10px;border-bottom:1px solid var(--soft);white-space:nowrap}.soc-table td{padding:10px;border-bottom:1px solid var(--soft);white-space:nowrap}.soc-table tr:last-child td{border-bottom:0}.soc-table td.hi{color:var(--hi)}.soc-table td.threat{color:var(--red)!important}.badge{display:inline-block;border-radius:20px;padding:3px 9px;font:10px 'IBM Plex Mono',monospace}.badge.ok{background:var(--tdim);color:var(--teal)}.badge.crit{background:var(--rdim);color:#ff8fa0}.badge.warn{background:var(--adim);color:#ffcf8a}.empty-state{padding:18px 4px;text-align:center;border:1px dashed var(--border);border-radius:8px;color:var(--lo);font:12px 'IBM Plex Mono',monospace}
</style>
""", unsafe_allow_html=True)


def query(sql, params=()):
    if not os.path.exists(DB_PATH):
        return pd.DataFrame()
    with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
        return pd.read_sql_query(sql, conn, params=params)


def get_columns(table_name):
    if not os.path.exists(DB_PATH):
        return set()
    with sqlite3.connect(DB_PATH) as conn:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})")}


def to_ist_text(series):
    if series.empty:
        return series
    return pd.to_datetime(series, errors="coerce", utc=True).dt.tz_convert(IST_TZ).dt.strftime("%Y-%m-%d %H:%M:%S IST")


def pct(num, den):
    return 0.0 if den == 0 else num * 100.0 / den


def safe_quantile(series, value):
    numeric = pd.to_numeric(series, errors="coerce").dropna()
    return None if numeric.empty else float(numeric.quantile(value))


def compute_metrics(packets):
    if packets.empty:
        return {"accuracy":0,"precision":0,"recall":0,"f1":0,"fpr":0,"tp":0,"fp":0,"tn":0,"fn":0}
    attack = packets["attack_type"].fillna("NONE") != "NONE"
    rejected = packets["gate1_pass"] == 0
    tp, fp, tn, fn = int((attack & rejected).sum()), int((~attack & rejected).sum()), int((~attack & ~rejected).sum()), int((attack & ~rejected).sum())
    precision, recall = pct(tp, tp + fp), pct(tp, tp + fn)
    return {"accuracy":pct(tp + tn, len(packets)),"precision":precision,"recall":recall,"f1":0 if precision + recall == 0 else 2 * precision * recall / (precision + recall),"fpr":pct(fp, fp + tn),"tp":tp,"fp":fp,"tn":tn,"fn":fn}


def load_data():
    packet_columns = get_columns("packets")
    alert_columns = get_columns("alerts")
    optional = [c for c in ["check_csm", "check_mba", "verification_latency_ms", "end_to_end_latency_ms", "patient_data_present"] if c in packet_columns]
    packet_select = ["id","timestamp","device_id","device_name","gate1_pass","reject_reason","check_registered","check_dbi_signature","check_ttl","check_hash","check_popc","attack_type","ttl_remaining","heart_rate","body_temp","battery_level","signal_strength"] + optional
    alert_status_column = "status" if "status" in alert_columns else "NULL AS status"
    gate2_columns = get_columns("gate2_auth_logs")
    gate2_session_columns = ", ".join(
        f"g.{column}" if column in gate2_columns else f"NULL AS {column}"
        for column in ["expires_at", "session_state"]
    )
    frames = [
        query(f"SELECT {', '.join(packet_select)} FROM packets ORDER BY id DESC LIMIT 2000"),
        query(f"SELECT id,timestamp,device_id,device_name,severity,cause,detail,acknowledged,{alert_status_column} FROM alerts ORDER BY id DESC"),
        query("SELECT device_id,device_name,status,threat_score,packets_sent,packets_rejected,last_seen FROM devices ORDER BY threat_score DESC"),
        query("SELECT id,timestamp,device_name,target_host,target_port,blocked,reason FROM bce_events ORDER BY id DESC LIMIT 300"),
        query(f"""
            SELECT g.device_id,COALESCE(NULLIF(d.device_name, ''), 'Unknown device') AS device_name,
                   g.result,g.timestamp,g.reason,{gate2_session_columns}
            FROM gate2_auth_logs AS g
            LEFT JOIN devices AS d ON d.device_id = g.device_id
            ORDER BY g.id DESC LIMIT 300
        """),
        query("SELECT device_id,device_type,firmware_version,last_patch_date,trustzone_attestation,certificate_validity,enrollment_status FROM device_posture"),
        query("""
            SELECT b.device_id,COALESCE(NULLIF(d.device_name, ''), b.device_id, 'Unknown device') AS device_name,
                   b.score,b.recorded_at,b.deviation
            FROM behavioral_scores AS b
            LEFT JOIN devices AS d ON d.device_id = b.device_id
            ORDER BY b.id DESC LIMIT 300
        """),
        query("""
            SELECT n.device_id,COALESCE(d.device_name,n.device_id,'Unknown device') AS device_name,
                   n.event_type,n.broker,n.tls_result,n.topic,n.observed_at,n.detail
            FROM network_telemetry AS n
            LEFT JOIN devices AS d ON d.device_id = n.device_id
            ORDER BY n.id DESC
        """),
        query("SELECT device_id,confirmation_hash,block_timestamp,source FROM audit_trail ORDER BY id DESC LIMIT 300"),
    ]
    for frame, column in zip(frames, ["timestamp","timestamp","last_seen","timestamp","timestamp",None,"recorded_at","observed_at","block_timestamp"]):
        if not frame.empty and column:
            frame[f"{column}_ist"] = to_ist_text(frame[column])
    if not frames[1].empty:
        frames[1]["status"] = frames[1].apply(incident_status, axis=1)
    if frames[6].empty and not frames[4].empty:
        derived = frames[4][["device_id", "device_name", "result", "timestamp", "timestamp_ist", "reason"]].copy()
        derived["score"] = derived.apply(
            lambda row: 100.0 if row["result"] == "PASS" else 0.0 if row["reason"] == "MBA_ANOMALY" else 25.0,
            axis=1,
        )
        derived["recorded_at"] = derived["timestamp"]
        derived["recorded_at_ist"] = derived["timestamp_ist"]
        derived["deviation"] = derived["reason"].fillna("NONE")
        derived["source"] = "Derived from Gate-2 decisions"
        frames[6] = derived[["device_id", "device_name", "score", "recorded_at", "recorded_at_ist", "deviation", "source"]]
    return frames


def run_simulation(mode, count):
    try:
        packets_before = None
        if mode in PACKET_SIMULATION_MODES:
            packets_before = int(query("SELECT COUNT(*) AS packet_count FROM packets").iloc[0, 0])
        result = subprocess.run([sys.executable, SIMULATOR, "--mode", mode, "--count", str(count)], cwd=BASE_DIR, capture_output=True, text=True, timeout=45, check=False)
        output = (result.stdout + result.stderr).strip()
        if result.returncode == 0 and packets_before is not None:
            deadline = time.monotonic() + 3
            packets_after = packets_before
            while time.monotonic() < deadline:
                packets_after = int(query("SELECT COUNT(*) AS packet_count FROM packets").iloc[0, 0])
                if packets_after - packets_before >= count:
                    break
                time.sleep(0.25)
            recorded = packets_after - packets_before
            if recorded < count:
                return 1, (
                    f"{output}\nPacket delivery incomplete: Gate 1 recorded {recorded} of {count} "
                    "packets. Start the MQTT broker and Gate 1 verifier, then retry."
                ).strip()
        return result.returncode, output
    except subprocess.TimeoutExpired:
        return 124, "Simulation timed out after 45 seconds."


def incident_context(cause, field):
    context = INCIDENT_CONTEXT.get(cause)
    if context is None and cause.startswith("GATE2_"):
        reason_code = cause[len("GATE2_"):]
        reason = reason_code.replace("_", " ").lower()
        context = {
            "attack_technique": GATE2_ATTACK_TECHNIQUES.get(
                reason_code, DEFAULT_INCIDENT_CONTEXT["attack_technique"]
            ),
            "description": f"Gate 2 rejected authentication: {reason}.",
            "recommended_action": "Verify the device credentials and challenge freshness; investigate repeated failures.",
            "automated_action_taken": "Authentication rejected at Gate 2 and incident logged.",
        }
    return (context or DEFAULT_INCIDENT_CONTEXT).get(field, DEFAULT_INCIDENT_CONTEXT[field])


def incident_gate(cause):
    if cause == "BCE_VIOLATION":
        return "BCE · Pre-gate"
    if cause.startswith("GATE2_"):
        return "Gate 2"
    if cause in GATE1_CAUSES:
        return "Gate 1"
    return "Unmapped"


def summarize_gate(number, packets, gate2, gate_events):
    if number == 1:
        if packets.empty:
            return None
        passed = packets["gate1_pass"].eq(1)
        timestamps = packets["timestamp"]
    elif number == 2:
        if gate2.empty:
            return None
        passed = gate2["result"].astype(str).str.upper().eq("PASS")
        timestamps = gate2["timestamp"]
    else:
        rows = gate_events[pd.to_numeric(gate_events["gate_number"], errors="coerce") == number]
        if rows.empty:
            return None
        passed = rows["result"].astype(str).str.upper().eq("PASS")
        timestamps = rows["event_time"]
    latest = pd.to_datetime(timestamps, errors="coerce", utc=True).max()
    last_event = "Unknown"
    if not pd.isna(latest):
        last_event = latest.tz_convert(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
    return {
        "passed": int(passed.sum()),
        "blocked": int((~passed).sum()),
        "last_event": last_event,
    }


def short_id(value):
    value = str(value or "")
    return f"{value[:8]}...{value[-6:]}" if len(value) > 16 else value


def session_state(row):
    if str(row.get("session_state") or "").upper() == "REVOKED":
        return "Revoked"
    if row["result"] != "PASS":
        return "N/A"
    expires_at = pd.to_numeric(row.get("expires_at"), errors="coerce")
    if pd.isna(expires_at):
        return "Expired"
    return "Active" if time.time() < float(expires_at) else "Expired"


def incident_status(row):
    status = str(row.get("status") or "").casefold()
    for allowed_status in INCIDENT_STATUSES:
        if status == allowed_status.casefold():
            return allowed_status
    return "Resolved" if row["acknowledged"] else "Open"


def prepare_network_events(network):
    if network.empty:
        return network

    view = network.copy()
    view["event"] = view.apply(
        lambda row: "UNAUTHORIZED_DESTINATION_ATTEMPT"
        if str(row["tls_result"]).upper() == "BLOCKED" or row["event_type"] == "UNAUTHORIZED_DESTINATION_ATTEMPT"
        else row["event_type"],
        axis=1,
    )
    view["verdict"] = view["tls_result"].map({"SUCCESS":"Allowed","BLOCKED":"Blocked"}).fillna("Unknown")
    view["reason"] = view.apply(
        lambda row: "Destination not on allowlist"
        if row["event"] == "UNAUTHORIZED_DESTINATION_ATTEMPT"
        else "Destination allowed by allowlist"
        if row["detail"] == "BCE allowlist match"
        else row["detail"] or "-",
        axis=1,
    )

    normal_broker = (
        view["event"].eq("MQTT_BROKER_CONNECTION")
        & view["broker"].eq("localhost:1883")
        & view["verdict"].eq("Allowed")
    )
    normal = view[normal_broker].groupby(
        ["device_name","event","broker","verdict","reason"],
        as_index=False,
    ).agg(
        occurrences=("observed_at_ist","size"),
        observed_at_ist=("observed_at_ist","max"),
    )
    other = view[~normal_broker].copy()
    other["occurrences"] = 1
    return pd.concat([normal, other], ignore_index=True, sort=False).sort_values("observed_at_ist", ascending=False)


def device_trust_counts(devices, gate2):
    counts = {"Trusted": 0, "Challenged": 0, "Quarantined": 0}
    successful_auth = gate2[gate2["result"] == "PASS"] if not gate2.empty else gate2
    latest_success = successful_auth.drop_duplicates("device_id", keep="first").set_index("device_id") if not successful_auth.empty else pd.DataFrame()
    quarantined_names = []
    for _, device in devices.iterrows():
        if str(device["status"]).strip().upper().startswith("QUARANTINE"):
            counts["Quarantined"] += 1
            quarantined_names.append(device["device_name"])
            continue
        if device["device_id"] in latest_success.index and session_state(latest_success.loc[device["device_id"]]) == "Active":
            counts["Trusted"] += 1
        else:
            counts["Challenged"] += 1
    return counts, quarantined_names


def patient_monitoring_summary(quarantined_names, packets, now=None):
    if not quarantined_names:
        return "Clear", []

    current_time = pd.Timestamp.now(tz="UTC") if now is None else pd.Timestamp(now)
    if current_time.tzinfo is None:
        current_time = current_time.tz_localize("UTC")
    else:
        current_time = current_time.tz_convert("UTC")

    rows = []
    for device_name in dict.fromkeys(quarantined_names):
        device_packets = packets[packets["device_name"].eq(device_name)] if not packets.empty else packets
        has_patient_data = pd.Series(False, index=device_packets.index)
        if "patient_data_present" in device_packets:
            has_patient_data |= device_packets["patient_data_present"].fillna(0).astype(str).str.lower().isin({"1", "true", "yes"})
        for column in ("heart_rate", "body_temp"):
            if column in device_packets:
                has_patient_data |= device_packets[column].notna()

        patient_packets = device_packets[has_patient_data]
        if patient_packets.empty:
            rows.append([device_name, "No evidence", "-"])
            continue

        patient_times = pd.to_datetime(patient_packets["timestamp"], errors="coerce", utc=True).dropna()
        if patient_times.empty:
            rows.append([device_name, "No evidence", "-"])
            continue
        last_seen = patient_times.max()
        active = current_time - PATIENT_MONITORING_WINDOW <= last_seen <= current_time
        status = "Active" if active else "Not active"
        observed = last_seen.tz_convert(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
        rows.append([device_name, status, observed])

    active_count = sum(row[1] == "Active" for row in rows)
    flag = "Review required" if active_count else "Quarantined devices present"
    return flag, rows


def latest_updated_text(sources):
    latest = []
    for frame, column in sources:
        if not frame.empty and column in frame:
            timestamps = pd.to_datetime(frame[column], errors="coerce", utc=True).dropna()
            if not timestamps.empty:
                latest.append(timestamps.max())
    if not latest:
        return "No evidence recorded"
    return max(latest).tz_convert(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")


def apk_card(title, value, detail, footer=""):
    return (
        "<div class='panel apk-card'>"
        f"<div class='apk-card-label'>{escape(title)}</div>"
        f"<div class='apk-card-value'>{escape(str(value))}</div>"
        f"<div class='apk-card-detail'>{escape(str(detail))}</div>"
        f"<div class='apk-card-footer'>{footer}</div>"
        "</div>"
    )


def normalize_deviation(value):
    if pd.isna(value):
        return None
    label = str(value).strip()
    if not label or label.casefold() == "none":
        return None
    if label.casefold() in {"mba deviation", "mba anomaly"}:
        return "MBA_ANOMALY"
    return re.sub(r"[^A-Za-z0-9]+", "_", label).strip("_").upper() or None


def bucket_deviations(score_view, now=None):
    columns = ["time_bucket", "bucket_period", "deviation", "deviation_count"]
    if score_view.empty:
        return pd.DataFrame(columns=columns)

    view = score_view[["recorded_at_ist", "deviation"]].copy()
    now_ist = pd.Timestamp.now(tz=IST_TZ).tz_localize(None) if now is None else pd.Timestamp(now)
    if now_ist.tzinfo is not None:
        now_ist = now_ist.tz_convert(IST_TZ).tz_localize(None)
    hourly_cutoff = now_ist - pd.Timedelta(days=7)
    recent = view["recorded_at_ist"] >= hourly_cutoff
    view["time_bucket"] = view["recorded_at_ist"].dt.floor("D")
    view.loc[recent, "time_bucket"] = view.loc[recent, "recorded_at_ist"].dt.floor("h")
    view["bucket_period"] = "day"
    view.loc[recent, "bucket_period"] = "hour"
    return (
        view.groupby(["time_bucket", "bucket_period", "deviation"], as_index=False)
        .size()
        .rename(columns={"size": "deviation_count"})
    )[columns]


def badge(value):
    text = str(value or "-")
    lowered = text.lower()
    kind = "ok" if lowered in {"pass", "success", "active", "allow", "allowed", "resolved", "false positive"} else "crit" if lowered in {"fail", "failed", "open", "blocked", "critical", "revoked"} else "warn" if lowered in {"warning", "not recorded", "not wired", "expired", "investigating", "contained"} else ""
    return f"<span class='badge {kind}'>{escape(text)}</span>" if kind else escape(text)


def html_table(headers, rows, badge_columns=(), threat_columns=(), scroll=False):
    header_html = "".join(f"<th>{escape(str(header))}</th>" for header in headers)
    body = []
    for row in rows:
        cells = []
        for index, value in enumerate(row):
            rendered = badge(value) if index in badge_columns else escape(str(value if value not in (None, "") else "-"))
            classes = []
            if index == 0:
                classes.append("hi")
            if index in threat_columns and ("evil" in str(value).lower() or "blocked" in str(value).lower()):
                classes.append("threat")
            cells.append(f"<td class='{' '.join(classes)}'>{rendered}</td>")
        body.append(f"<tr>{''.join(cells)}</tr>")
    if not body:
        body.append(f"<tr><td colspan='{len(headers)}'><div class='empty-state'>No records available</div></td></tr>")
    wrapper_class = "html-table-wrap scroll-log" if scroll else "html-table-wrap"
    return f"<div class='{wrapper_class}'><table class='soc-table'><thead><tr>{header_html}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"


def main():
    packets, alerts, devices, bce, gate2, posture, scores, network, audit = load_data()
    gate_events = query(
        "SELECT gate_number,result,event_time,reason FROM gate_events ORDER BY id DESC LIMIT 2000"
    )
    metrics = compute_metrics(packets)
    p95 = safe_quantile(packets["verification_latency_ms"], .95) if "verification_latency_ms" in packets else None
    open_incidents = alerts[alerts["status"].isin(UNRESOLVED_STATUSES)] if not alerts.empty else alerts
    open_gate1 = open_incidents[open_incidents["cause"].isin(GATE1_CAUSES)] if not open_incidents.empty else open_incidents
    st.markdown(f"<div class='soc-header'><div class='brand'><div class='brand-mark'>C</div><div><div class='brand-title'>CADS Security Operations Center</div><div class='brand-sub'>Credential-Agnostic Data Sovereignty · IoMT Trust Pipeline</div></div></div><span class='live-pill'><span class='live-dot'></span>AUTO-REFRESH · {time.strftime('%H:%M:%S IST')}</span></div>", unsafe_allow_html=True)
    tab_ops, tab_eval, tab_live = st.tabs(["SOC Operations", "CADS Evaluation", "Live Simulations"])

    with tab_ops:
        incident_group_count = open_incidents.groupby(["cause", "severity"]).ngroups if not open_incidents.empty else 0
        severity_groups = open_incidents.groupby("severity")["cause"].nunique().sort_index() if not open_incidents.empty else pd.Series(dtype=int)
        severity_badges = "".join(
            f"<span class='apk-status {escape(str(severity).lower())}'>{int(count)} {escape(str(severity).upper())}</span>"
            for severity, count in severity_groups.items()
        ) or "<span class='note'>No open incidents</span>"
        trust_counts, quarantined_names = device_trust_counts(devices, gate2)
        trust_detail = " · ".join(f"{trust_counts[state]} {state.lower()}" for state in ("Trusted", "Challenged", "Quarantined"))
        latest_handshakes = gate2.head(11)
        handshake_successes = int((latest_handshakes["result"] == "PASS").sum()) if not latest_handshakes.empty else 0
        handshake_attempts = len(latest_handshakes)
        handshake_rate = pct(handshake_successes, handshake_attempts)
        handshake_bar = f"<div class='apk-progress'><span style='width:{handshake_rate:.1f}%'></span></div>"
        apk_columns = st.columns(3)
        with apk_columns[0]:
            st.markdown(apk_card("Open incidents", incident_group_count, f"({len(open_incidents)} events)", severity_badges), unsafe_allow_html=True)
        with apk_columns[1]:
            st.markdown(apk_card("Devices by trust state", len(devices), trust_detail, "<span class='note'>Trusted = active Gate-2 session</span>"), unsafe_allow_html=True)
        with apk_columns[2]:
            handshake_detail = f"{handshake_rate:.0f}% success · latest {handshake_attempts}" if handshake_attempts else "No handshake attempts recorded"
            st.markdown(apk_card("Handshake success (latest 11)", f"{handshake_successes} / {handshake_attempts}", handshake_detail, handshake_bar), unsafe_allow_html=True)
        updated_text = latest_updated_text([
            (packets, "timestamp"),
            (alerts, "timestamp"),
            (devices, "last_seen"),
            (bce, "timestamp"),
            (gate2, "timestamp"),
            (network, "observed_at"),
            (audit, "block_timestamp"),
        ])
        mode_class = "live" if DATA_MODE == "LIVE" else "simulated"
        st.markdown(
            f"<div class='operational-meta'>Last updated: {escape(updated_text)} "
            f"<span class='apk-status {mode_class}'>{DATA_MODE}</span></div>",
            unsafe_allow_html=True,
        )
        st.markdown("<div class='section-label'>Gate pipeline flow</div>", unsafe_allow_html=True)
        st.caption(
            "BCE blocks off-allowlist destinations before MQTT ingress. CSM is Gate 1's first packet-structure check. "
            "In the current verifier, DBI, TTL, hash, PoPC and sensor checks also execute inside Gate 1."
        )
        selected_gate = st.session_state.get("incident_gate_filter")
        bce_summary = None
        if not bce.empty:
            bce_passed = bce["blocked"].eq(0)
            latest_bce = pd.to_datetime(bce["timestamp"], errors="coerce", utc=True).max()
            bce_summary = {
                "passed": int(bce_passed.sum()),
                "blocked": int((~bce_passed).sum()),
                "last_event": (
                    latest_bce.tz_convert(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
                    if not pd.isna(latest_bce) else "Unknown"
                ),
            }
        bce_columns = st.columns([1, 4])
        with bce_columns[0]:
            bce_filter = "BCE · Pre-gate"
            bce_button_label = "BCE · Show all" if selected_gate == bce_filter else "BCE · Filter incidents"
            if st.button(bce_button_label, key="gate_filter_bce", use_container_width=True):
                st.session_state["incident_gate_filter"] = None if selected_gate == bce_filter else bce_filter
                st.rerun()
        with bce_columns[1]:
            if bce_summary:
                st.caption(
                    f"Pre-gate network enforcement · {bce_summary['passed']} passed · "
                    f"{bce_summary['blocked']} blocked · last event {bce_summary['last_event']}"
                )
            else:
                st.markdown("<div class='note'>BCE · NO DATA</div>", unsafe_allow_html=True)
        gate_specs = [
            (1, "DBI", "Device identity/signature · CSM checks packet structure first"),
            (2, "MBA", "Behavior check"),
            (3, "C-TTL", "Key and session lifetime"),
            (4, "PoPC", "Path check"),
            (5, "Trust decision", "Final access decision"),
        ]
        gate_columns = st.columns(5)
        for column, (number, module, subtitle) in zip(gate_columns, gate_specs):
            gate_label = f"Gate {number}"
            selected = selected_gate == gate_label
            with column:
                label = f"{gate_label} · {module}" + (" ✓" if selected else "")
                if st.button(label, key=f"gate_filter_{number}", use_container_width=True):
                    st.session_state["incident_gate_filter"] = None if selected else gate_label
                    st.rerun()
                st.caption(subtitle)
                activity = summarize_gate(number, packets, gate2, gate_events)
                if activity is None:
                    st.markdown("<div class='note'>NO DATA</div>", unsafe_allow_html=True)
                else:
                    st.markdown(
                        f"<div class='note'>{activity['passed']} passed · {activity['blocked']} blocked</div>"
                        f"<div class='note'>Last event: {escape(activity['last_event'])}</div>",
                        unsafe_allow_html=True,
                    )
        identity, crypto = st.columns(2)
        with identity:
            st.markdown("<div class='panel'><div class='panel-title'>Device identity and posture</div>", unsafe_allow_html=True)
            if devices.empty: st.info("No enrolled devices.")
            else:
                view = devices.rename(columns={"device_name":"device","last_seen_ist":"last_seen"})
                if not posture.empty: view = view.merge(posture, on="device_id", how="left")
                for column in ["device_type","firmware_version","last_patch_date","trustzone_attestation","certificate_validity","enrollment_status"]:
                    if column not in view: view[column] = "Not recorded"
                    view[column] = view[column].fillna("Not recorded")
                missing_enrollment = view["enrollment_status"].eq("Not recorded")
                view.loc[missing_enrollment, "enrollment_status"] = view.loc[missing_enrollment, "status"]
                rows = view[["device","device_id","enrollment_status","device_type"]].head(20).values.tolist()
                st.markdown(html_table(["Device", "Device ID", "Enrollment", "DBI baseline"], [(row[0], short_id(row[1]), row[2], "Not established") for row in rows], badge_columns=(2,), scroll=True), unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)
        with crypto:
            st.markdown("<div class='panel'><div class='panel-title'>Crypto session and key exchange</div>", unsafe_allow_html=True)
            if gate2.empty: st.info("No Gate-2 sessions authenticated.")
            else:
                view = gate2.copy(); view["ECDH"] = view["result"].map({"PASS":"Success","FAIL":"Failed"}).fillna("Unknown"); view["reason"] = view["reason"].fillna("-").replace("", "-"); view["Session State"] = view.apply(session_state, axis=1)
                pass_count = int((gate2["result"] == "PASS").sum())
                st.markdown(f"<div class='note'>Pass rate: {pass_count}/{len(gate2)} · showing latest 7 decisions</div>", unsafe_allow_html=True)
                rows = view[["device_name","ECDH","reason","timestamp_ist","Session State"]].head(7).values.tolist()
                st.markdown(html_table(["Device Name", "ECDH", "Failure reason", "Time", "Session State"], rows, badge_columns=(1, 4), scroll=True), unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)
        incidents, network_panel = st.columns(2)
        with incidents:
            st.markdown("<div class='panel'><div class='panel-title'>Incidents · aggregated</div>", unsafe_allow_html=True)
            if alerts.empty: st.info("No incidents recorded.")
            else:
                incident_rows = alerts.copy()
                incident_rows["gate"] = incident_rows["cause"].map(incident_gate)
                if selected_gate:
                    incident_rows = incident_rows[incident_rows["gate"] == selected_gate]
                    st.caption(f"Filtered to {selected_gate} · click its gate button again to show all incidents.")
                if incident_rows.empty:
                    st.info(f"No incidents recorded for {selected_gate}." if selected_gate else "No incidents recorded.")
                    incident_rows = None
                if incident_rows is not None:
                    view = incident_rows.groupby(["gate","cause","severity"], as_index=False).agg(
                        count=("id","count"),
                        unique_devices=("device_id","nunique"),
                        first_seen=("timestamp_ist","min"),
                        last_seen=("timestamp_ist","max"),
                    )
                    latest_status = incident_rows.sort_values("id").groupby(["gate","cause","severity"], as_index=False).tail(1)[["gate","cause","severity","status"]]
                    view = view.merge(latest_status, on=["gate","cause","severity"], how="left")
                    for field in ["attack_technique","description","recommended_action","automated_action_taken"]:
                        view[field] = view["cause"].map(
                            lambda cause: incident_context(cause, field)
                        )
                    view = view.sort_values("count", ascending=False).head(30)
                    rows = view[[
                        "gate","cause","severity","count","unique_devices","first_seen","last_seen",
                        "attack_technique","description","recommended_action","automated_action_taken","status",
                    ]].values.tolist()
                    st.markdown(html_table(
                        ["Stopped at","Cause","Severity","Count","Unique devices","First seen (IST)","Last seen (IST)","ATT&CK technique","Description","Recommended action","Automated action taken","Status"],
                        rows,
                        badge_columns=(2, 11),
                        scroll=True,
                    ), unsafe_allow_html=True)
                    st.caption("Status reflects the latest alert in each group; updates apply to all alerts with that cause and severity.")
                    group_labels = [f"{row.cause} · {row.severity}" for row in view.itertuples()]
                    group_by_label = {f"{row.cause} · {row.severity}": row for row in view.itertuples()}
                    with st.form("incident_status_form"):
                        selected_label = st.selectbox("Incident group", group_labels)
                        selected_group = group_by_label[selected_label]
                        status_key = f"incident_status_{selected_group.cause}_{selected_group.severity}"
                        new_status = st.selectbox(
                            "Status",
                            INCIDENT_STATUSES,
                            index=INCIDENT_STATUSES.index(selected_group.status),
                            key=status_key,
                        )
                        submitted = st.form_submit_button("Apply status")
                    if submitted:
                        acknowledged = int(new_status in RESOLVED_STATUSES)
                        with sqlite3.connect(DB_PATH) as conn:
                            updated = conn.execute(
                                "UPDATE alerts SET status = ?, acknowledged = ? WHERE cause = ? AND severity = ?",
                                (new_status, acknowledged, selected_group.cause, selected_group.severity),
                            ).rowcount
                        if updated == 0:
                            st.error("No alerts matched the selected incident group.")
                        else:
                            st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)
        with network_panel:
            st.markdown("<div class='panel'><div class='panel-title'>Network telemetry</div>", unsafe_allow_html=True)
            if network.empty: st.info("No MQTT, TLS, or topic telemetry recorded.")
            else:
                network_view = prepare_network_events(network)
                rows = network_view[[
                    "device_name","event","broker","verdict","reason","occurrences","observed_at_ist",
                ]].values.tolist()
                st.markdown(html_table(
                    ["Device Name","Event","Endpoint","Verdict","Reason","Occurrences","Observed (IST)"],
                    rows,
                    badge_columns=(3,),
                    threat_columns=(2,),
                    scroll=True,
                ), unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)
            safety_value, safety_rows = patient_monitoring_summary(quarantined_names, packets)
            st.markdown("<div class='panel'><div class='panel-title'>Patient-safety flag</div>", unsafe_allow_html=True)
            if not quarantined_names:
                st.info("No quarantined devices recorded.")
            else:
                active_count = sum(row[1] == "Active" for row in safety_rows)
                st.metric("Status", safety_value, f"{active_count} of {len(safety_rows)} with recent patient telemetry")
                st.markdown(html_table(
                    ["Quarantined device", "Patient telemetry", "Last observed (IST)"],
                    safety_rows,
                    badge_columns=(1,),
                    scroll=True,
                ), unsafe_allow_html=True)
                st.caption(
                    "Active means a patient-vitals presence marker was seen in the last 5 minutes. "
                    "Values are not displayed; a rejected packet does not establish trusted clinical monitoring."
                )
            st.markdown("</div>", unsafe_allow_html=True)
        score_panel, audit_panel = st.columns(2)
        with score_panel:
            st.markdown("<div class='panel'><div class='panel-title'>Behavioral score and deviations</div>", unsafe_allow_html=True)
            if scores.empty: st.info("No DBI/MBA score history recorded.")
            else:
                score_note = scores["source"].iloc[0] if "source" in scores else ""
                if score_note: st.caption(score_note)
                score_view = scores.copy()
                score_view["score"] = pd.to_numeric(score_view["score"], errors="coerce")
                score_view["deviation"] = score_view["deviation"].map(normalize_deviation)
                score_view["recorded_at"] = pd.to_datetime(score_view["recorded_at"], errors="coerce", utc=True)
                score_view["recorded_at_ist"] = score_view["recorded_at"].dt.tz_convert(IST_TZ).dt.tz_localize(None)
                score_view = score_view.dropna(subset=["score", "deviation", "recorded_at"])
                if score_view.empty:
                    st.info("No deviation events recorded.")
                else:
                    st.caption("Hourly buckets for the last 7 days; daily buckets for older records.")
                    bucketed_scores = bucket_deviations(score_view)
                    chart = alt.Chart(bucketed_scores).mark_bar().encode(
                        x=alt.X(
                            "time_bucket:T",
                            title="Time (IST)",
                            axis=alt.Axis(format="%d %b %H:%M", labelAngle=-45, labelOverlap=True, tickCount=6),
                        ),
                        y=alt.Y("deviation_count:Q", title="Number of deviations", stack="zero"),
                        color=alt.Color(
                            "deviation:N",
                            title="Deviation type",
                            legend=alt.Legend(orient="bottom", columns=3),
                        ),
                        tooltip=[
                            alt.Tooltip("time_bucket:T", title="Time bucket"),
                            alt.Tooltip("bucket_period:N", title="Bucket size"),
                            alt.Tooltip("deviation:N", title="Deviation"),
                            alt.Tooltip("deviation_count:Q", title="Count"),
                        ],
                    ).properties(height=280)
                    st.altair_chart(chart, width="stretch")
                    st.markdown(html_table(
                        ["Device", "Score", "Recorded (IST)", "Deviation"],
                        score_view[["device_name","score","recorded_at_ist","deviation"]].head(25).values.tolist(),
                        scroll=True,
                    ), unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)
        with audit_panel:
            st.markdown("<div class='panel'><div class='panel-title'>BCE audit trail</div>", unsafe_allow_html=True)
            st.metric("Ledger confirmations", len(audit))
            if audit.empty: st.info("BCE not connected")
            else: st.markdown(html_table(["Device ID", "Confirmation hash", "Block timestamp", "Source"], audit[["device_id","confirmation_hash","block_timestamp_ist","source"]].values.tolist()), unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

    with tab_eval:
        st.markdown("<div class='section-label'>CADS Evaluation</div>", unsafe_allow_html=True)
        st.markdown("<div class='section-label'>Operational summary</div>", unsafe_allow_html=True)
        kpis = st.columns(5)
        kpis[0].metric("Active devices", len(devices))
        kpis[1].metric("Open incidents", len(open_incidents))
        kpis[2].metric("Detection recall", f"{metrics['recall']:.1f}%")
        kpis[3].metric("False positive rate", f"{metrics['fpr']:.1f}%")
        kpis[4].metric("Verify latency p95", "N/A" if p95 is None else f"{p95:.2f} ms")
        st.markdown("<div class='panel'><div class='panel-title'>Reviewer evidence summary</div><div class='note'>Metrics are computed from persisted packet and Gate-2 evidence. Empty sources are N/A.</div></div>", unsafe_allow_html=True)
        left, right = st.columns(2)
        with left:
            st.markdown("<div class='panel'><div class='panel-title'>Confusion matrix</div>", unsafe_allow_html=True); st.dataframe(pd.DataFrame([[metrics["tp"],metrics["fn"]],[metrics["fp"],metrics["tn"]],], index=["Actual attack","Actual benign"], columns=["Predicted attack","Predicted benign"]), use_container_width=True); st.markdown("</div>", unsafe_allow_html=True)
        with right:
            st.markdown("<div class='panel'><div class='panel-title'>Latency and overhead</div>", unsafe_allow_html=True)
            rows = []
            for label, column, quantile in [("Gate 1 verification mean","verification_latency_ms",None),("Gate 1 verification p95","verification_latency_ms",.95),("End-to-end mean","end_to_end_latency_ms",None)]:
                if column in packets and not packets.empty:
                    numeric = pd.to_numeric(packets[column], errors="coerce").dropna(); value = numeric.quantile(quantile) if quantile else numeric.mean(); rows.append({"Metric":label,"Value (ms)":round(float(value),3) if not numeric.empty else "N/A"})
                else: rows.append({"Metric":label,"Value (ms)":"N/A"})
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True); st.markdown("</div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-title'>Six-algorithm health and evidence contract</div>", unsafe_allow_html=True)
        coverage = []
        if not packets.empty:
            for label, column in [("DBI","check_dbi_signature"),("C-TTL","check_ttl"),("PoPC","check_popc"),("CSM","check_csm"),("MBA","check_mba")]: coverage.append({"Algorithm":label,"Evidence":f"packets.{column}","Pass rate":f"{pct((packets[column] == 1).sum(),len(packets)):.1f}%" if column in packets else "N/A"})
        coverage += [{"Algorithm":"BCE","Evidence":"bce_events.blocked","Pass rate":f"{pct((bce['blocked'] == 1).sum(),len(bce)):.1f}%" if not bce.empty else "N/A"}]
        st.dataframe(pd.DataFrame(coverage), use_container_width=True, hide_index=True); st.markdown("</div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-title'>Gate-2 authentication health</div>", unsafe_allow_html=True)
        gate2_rate = f"{pct((gate2['result'] == 'PASS').sum(), len(gate2)):.1f}%" if not gate2.empty else "N/A"
        st.markdown(html_table(["Protocol", "Evidence", "Pass rate", "Latest state"], [["Gate-2 ECDSA/ECDH/MBA", "gate2_auth_logs.result", gate2_rate, gate2.iloc[0]["result"] if not gate2.empty else "N/A"]], badge_columns=(3,)), unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-title'>Reviewer interpretation</div><ul><li>Attack samples are labeled by scenario mode and evaluated against Gate-1 rejection.</li><li>Gate-2 separately measures nonce replay, response timing, signature validity, ECDH session creation, and MBA behavior.</li><li>Session key material and session identifiers are never rendered.</li></ul></div>", unsafe_allow_html=True)

    with tab_live:
        st.markdown("<div class='section-label'>Live simulations and attack stimulation</div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-title'>Run a real CADS scenario</div><div class='note'>Each action runs the selected CADS scenario, writes SQLite evidence, and refreshes the page.</div>", unsafe_allow_html=True)
        st.caption("Packet scenarios require the MQTT broker and Gate 1 verifier; C2 and Gate-2 scenarios log their own evidence.")
        scenario = st.selectbox("Scenario", ["normal","tamper","replay","bad_sig","anomaly","c2","gate2_normal","gate2_bad_sig","gate2_replay","gate2_stale","gate2_mba"], format_func=lambda value: value.replace("_"," ").title())
        count = st.number_input("Packet count", min_value=1, max_value=50, value=1, step=1, disabled=scenario.startswith("gate2_") or scenario == "c2")
        if st.button("Run simulation", type="primary"):
            code, output = run_simulation(scenario, int(count)); st.session_state["last_simulation"] = output; st.session_state["last_simulation_code"] = code; st.rerun()
        if st.session_state.get("last_simulation"):
            st.markdown(f"**Last run: {'PASS' if st.session_state.get('last_simulation_code') == 0 else 'FAILED'}**"); st.code(st.session_state["last_simulation"])
        st.markdown("</div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-title'>Recent Gate-2 decisions</div>", unsafe_allow_html=True)
        if gate2.empty: st.info("No Gate-2 decisions recorded.")
        else: st.dataframe(gate2[["device_name","result","timestamp_ist","reason"]].head(50).rename(columns={"device_name":"Device Name","result":"Result","timestamp_ist":"Time","reason":"Failure reason"}), use_container_width=True, hide_index=True)
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(f"<div class='note'>Last ingestion: {packets.iloc[0]['timestamp_ist'] if not packets.empty else 'N/A'} · Source: SQLite evidence store · Refresh interval: {REFRESH_INTERVAL}s</div>", unsafe_allow_html=True)
    time.sleep(REFRESH_INTERVAL); st.rerun()


if __name__ == "__main__":
    main()