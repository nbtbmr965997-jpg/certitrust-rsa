# database.py - SQLite Database Helper (v5: Auto CERT ID + Revocation Registry + Audit Logs)
import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join("data", "certificates.db")

def init_db():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cert_id TEXT NOT NULL UNIQUE,
            issue_date TEXT NOT NULL,
            name TEXT NOT NULL,
            reg TEXT NOT NULL,
            dept TEXT NOT NULL,
            cgpa TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            revoked_reason TEXT DEFAULT '',
            revoked_at TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cert_id TEXT NOT NULL,
            result TEXT NOT NULL,
            tampered_fields TEXT DEFAULT '',
            checked_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def generate_next_cert_id():
    """Auto-generate unique Certificate ID like CERT-2026-0001."""
    year = datetime.now().strftime("%Y")
    prefix = f"CERT-{year}-"
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT cert_id FROM certificates WHERE cert_id LIKE ? ORDER BY id DESC LIMIT 1", (prefix + "%",))
    row = cursor.fetchone()
    conn.close()
    if row and row[0]:
        try:
            last_num = int(row[0].split("-")[-1])
            return f"{prefix}{last_num + 1:04d}"
        except ValueError:
            pass
    return f"{prefix}0001"

def save_certificate(cert_id, issue_date, name, reg, dept, cgpa, sha256_hash, signature):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        INSERT OR REPLACE INTO certificates
        (cert_id, issue_date, name, reg, dept, cgpa, sha256_hash, signature, status, revoked_reason, revoked_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', '', '', ?)
    """, (cert_id, issue_date, name, reg, dept, cgpa, sha256_hash, signature, created_at))
    conn.commit()
    conn.close()

def revoke_certificate(cert_id, reason="Revoked by College Admin"):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    revoked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        UPDATE certificates
        SET status = 'REVOKED', revoked_reason = ?, revoked_at = ?
        WHERE cert_id = ?
    """, (reason, revoked_at, cert_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated

def restore_certificate(cert_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE certificates
        SET status = 'ACTIVE', revoked_reason = '', revoked_at = ''
        WHERE cert_id = ?
    """, (cert_id,))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated

def log_verification(cert_id, result, tampered_fields=""):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        INSERT INTO audit_logs (cert_id, result, tampered_fields, checked_at)
        VALUES (?, ?, ?, ?)
    """, (cert_id, result, tampered_fields, checked_at))
    conn.commit()
    conn.close()

def get_audit_logs(limit=50):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_all_certificates():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM certificates ORDER BY id DESC")
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_certificate_by_id(cert_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM certificates WHERE cert_id = ?", (cert_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_active_certificate_by_reg(reg, dept):
    """Check if an ACTIVE certificate already exists for this Register Number in the same Department."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """SELECT * FROM certificates
           WHERE UPPER(TRIM(reg)) = UPPER(TRIM(?))
             AND UPPER(TRIM(dept)) = UPPER(TRIM(?))
             AND status = 'ACTIVE'
           LIMIT 1""",
        (reg, dept)
    )
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None
