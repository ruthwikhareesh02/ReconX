import sqlite3

def init_db():
    conn = sqlite3.connect("reconx.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT,
        ip TEXT,
        risk TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()


def insert_scan(target, ip, risk):
    conn = sqlite3.connect("reconx.db")
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO scans (target, ip, risk) VALUES (?, ?, ?)",
        (target, ip, risk)
    )

    conn.commit()
    conn.close()


def get_scans():
    conn = sqlite3.connect("reconx.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM scans ORDER BY timestamp DESC")
    data = cursor.fetchall()

    conn.close()
    return data