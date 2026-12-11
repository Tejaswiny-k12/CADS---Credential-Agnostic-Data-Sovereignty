import sqlite3

from simulator import simulator


def test_bce_logs_unauthorized_destinations_as_distinct_network_events(tmp_path, monkeypatch):
    db_path = tmp_path / "telemetry.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE bce_events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                device_name TEXT NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                blocked INTEGER NOT NULL,
                reason TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE network_telemetry (
                id INTEGER PRIMARY KEY,
                device_id TEXT,
                event_type TEXT NOT NULL,
                broker TEXT,
                tls_result TEXT,
                topic TEXT,
                observed_at TEXT NOT NULL,
                detail TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                cause TEXT NOT NULL,
                detail TEXT,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                source TEXT,
                source_event_id INTEGER
            )
        """)

    monkeypatch.setattr(simulator, "DB_PATH", str(db_path))
    assert simulator.bce_check("localhost", 1883, "device-1", "Device One")
    assert not simulator.bce_check("unapproved.example", 4444, "device-1", "Device One")

    with sqlite3.connect(db_path) as conn:
        events = conn.execute(
            "SELECT device_id,event_type,tls_result,detail FROM network_telemetry ORDER BY id"
        ).fetchall()
        bce_device_names = conn.execute("SELECT DISTINCT device_name FROM bce_events").fetchall()
        alerts = conn.execute(
            "SELECT device_id,device_name,severity,cause,source FROM alerts"
        ).fetchall()

    assert events == [
        ("device-1", "MQTT_BROKER_CONNECTION", "SUCCESS", "BCE allowlist match"),
        ("device-1", "UNAUTHORIZED_DESTINATION_ATTEMPT", "BLOCKED", "Destination not on allowlist"),
    ]
    assert bce_device_names == [("Device One",)]
    assert alerts == [("device-1", "Device One", "HIGH", "BCE_VIOLATION", "BCE")]
