import sqlite3

from database import init_db as database_init


def test_ensure_schema_adds_alert_status_without_changing_existing_ack(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE packets (id INTEGER PRIMARY KEY)")
        conn.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                cause TEXT NOT NULL,
                detail TEXT,
                acknowledged INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.execute("""
            INSERT INTO alerts (timestamp, device_id, device_name, severity, cause, acknowledged)
            VALUES ('2026-01-01T00:00:00+05:30', 'device-1', 'Device 1', 'HIGH', 'HASH_MISMATCH', 1)
        """)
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
            INSERT INTO bce_events
                (id, timestamp, device_name, target_host, target_port, blocked, reason)
            VALUES (17, '2026-01-02T00:00:00+05:30', 'Device 1', 'c2.example', 4444, 1, 'BCE_VIOLATION')
        """)
        conn.execute("""
            CREATE TABLE gate2_auth_logs (
                id INTEGER PRIMARY KEY,
                device_id TEXT NOT NULL,
                gate_name TEXT NOT NULL,
                result TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                session_key_id TEXT,
                reason TEXT
            )
        """)
        conn.execute("""
            INSERT INTO gate2_auth_logs
                (id, device_id, gate_name, result, timestamp, reason)
            VALUES (3, 'device-1', 'gate2_auth', 'FAIL', '2026-01-03T00:00:00+05:30', 'BAD_SIGNATURE')
        """)

    monkeypatch.setattr(database_init, "DB_PATH", str(db_path))
    database_init.ensure_schema()
    database_init.ensure_schema()

    with sqlite3.connect(db_path) as conn:
        packet_columns = {row[1] for row in conn.execute("PRAGMA table_info(packets)")}
        columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
        status, acknowledged = conn.execute("SELECT status, acknowledged FROM alerts").fetchone()
        migrated = conn.execute(
            "SELECT cause, source, source_event_id FROM alerts WHERE source IS NOT NULL ORDER BY source"
        ).fetchall()
    assert "patient_data_present" in packet_columns
    assert "status" in columns
    assert {"source", "source_event_id"} <= columns
    assert status is None
    assert acknowledged == 1
    assert migrated == [
        ("BCE_VIOLATION", "BCE", 17),
        ("GATE2_BAD_SIGNATURE", "GATE2", 3),
    ]
