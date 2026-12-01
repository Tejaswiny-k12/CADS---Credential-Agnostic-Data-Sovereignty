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

    monkeypatch.setattr(database_init, "DB_PATH", str(db_path))
    database_init.ensure_schema()

    with sqlite3.connect(db_path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
        status, acknowledged = conn.execute("SELECT status, acknowledged FROM alerts").fetchone()
    assert "status" in columns
    assert status is None
    assert acknowledged == 1
