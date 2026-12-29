import sqlite3
from datetime import datetime

DB_NAME = "scans.db"

def connect():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row   # lets us use row["port"] instead of row[2]
    return conn

def init_db():
    conn = connect()
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_time TEXT,
        target TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        ip TEXT,
        port INTEGER,
        service TEXT,
        banner TEXT,
        risk TEXT,
        note TEXT)""")
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(scans)")]
    if "duration" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN duration REAL")
    conn.commit()
    conn.close()

def save_scan(target, results, duration=None):
    conn = connect()
    cur = conn.cursor()
    cur.execute("INSERT INTO scans (scan_time, target, duration) VALUES (?, ?, ?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), target, duration))
    scan_id = cur.lastrowid
    for host in results:
        for p in host["ports"]:
            cur.execute(
                "INSERT INTO findings (scan_id, ip, port, service, banner, risk, note) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (scan_id, host["ip"], p["port"], p["service"],
                 p["banner"], p["risk"], p["note"]))
    conn.commit()
    conn.close()
    return scan_id

def get_scans():
    conn = connect()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return rows

def get_findings(scan_id):
    conn = connect()
    rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    conn.close()
    return rows

def delete_scan(scan_id):
    conn = connect()
    conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()

def delete_scans(scan_ids):
    for scan_id in scan_ids:
        delete_scan(scan_id)

def delete_all_scans():
    conn = connect()
    conn.execute("DELETE FROM findings")
    conn.execute("DELETE FROM scans")
    conn.commit()
    conn.close()