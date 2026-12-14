"""Database for PQC isolation."""
from __future__ import annotations
import sqlite3
import os
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone
import hashlib

PQC_DB_PATH = Path(os.getenv("PQC_DB_PATH", "/data/pqc.db"))

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

@contextmanager
def connect():
    global PQC_DB_PATH
    try:
        PQC_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not os.access(PQC_DB_PATH.parent, os.W_OK):
            raise PermissionError("PQC DB directory not writable")
    except OSError:
        PQC_DB_PATH = Path("/tmp/pqc.db")
        PQC_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(PQC_DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")
    try:
        yield db
        db.commit()
    finally:
        db.close()

def init():
    with connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS cbom_logs (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                hostname TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                finished_at TEXT,
                outcome TEXT NOT NULL,
                duration_seconds REAL,
                error_detail TEXT
            );
            CREATE INDEX IF NOT EXISTS cbom_logs_requested_idx ON cbom_logs(requested_at DESC);
            CREATE INDEX IF NOT EXISTS cbom_logs_user_idx ON cbom_logs(user_id, requested_at DESC);
            
            CREATE TABLE IF NOT EXISTS cbom_reports (
                cbom_id INTEGER PRIMARY KEY REFERENCES cbom_logs(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                report_blob BLOB NOT NULL
            );
        """)
        db.execute(
            "UPDATE cbom_logs SET outcome='error', finished_at=?, error_detail='interrupted' WHERE outcome IN ('running', 'queued')",
            (utc_now(),)
        )
        # Deduplicate historical rows per (user_id, lower(hostname)), keeping the latest row
        db.execute("""
            DELETE FROM cbom_logs
            WHERE id NOT IN (
                SELECT MAX(id) FROM cbom_logs GROUP BY user_id, LOWER(hostname)
            )
        """)

# CBOM functions
def _target_key(uri: str) -> str:
    from urllib.parse import urlparse
    raw = (uri or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip().lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if not host:
        return raw.lower()
    if port and port != 443:
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return host

def enqueue_cbom(user_id: int, uri: str) -> int:
    host = _target_key(uri)
    with connect() as db:
        db.execute("DELETE FROM cbom_logs WHERE user_id=? AND LOWER(hostname)=?", (user_id, host))
        cur = db.execute("""
            INSERT INTO cbom_logs(user_id,hostname,requested_at,outcome)
            VALUES(?,?,?, 'queued')
        """, (user_id, host, utc_now()))
        return int(cur.lastrowid)

def start_cbom(cbom_id: int) -> None:
    with connect() as db:
        db.execute("UPDATE cbom_logs SET outcome='running' WHERE id=?", (cbom_id,))

def begin_cbom(user_id: int, uri: str) -> int:
    host = _target_key(uri)
    with connect() as db:
        db.execute("DELETE FROM cbom_logs WHERE user_id=? AND LOWER(hostname)=?", (user_id, host))
        cur = db.execute("""
            INSERT INTO cbom_logs(user_id,hostname,requested_at,outcome)
            VALUES(?,?,?, 'running')
        """, (user_id, host, utc_now()))
        return int(cur.lastrowid)

def finish_cbom(cbom_id: int, outcome: str, duration: float, error: str | None = None) -> None:
    with connect() as db:
        db.execute("""
            UPDATE cbom_logs SET finished_at=?,outcome=?,duration_seconds=?,
                error_detail=? WHERE id=?
        """, (utc_now(), outcome, round(duration, 3), (error or "")[:500] or None, cbom_id))

def get_cbom_rows_by_ids(user_id: int, ids: list[int]):
    if not ids:
        return []
    by_id: dict[int, dict] = {}
    with connect() as db:
        for idx in range(0, len(ids), 500):
            chunk = ids[idx:idx + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = db.execute(
                f"SELECT id, hostname, requested_at, finished_at, outcome FROM cbom_logs WHERE user_id=? AND id IN ({placeholders})",
                (user_id, *chunk)
            ).fetchall()
            for r in rows:
                by_id[int(r["id"])] = dict(r)
    return [by_id[i] for i in ids if i in by_id]

def count_user_cboms(user_id: int) -> int:
    with connect() as db:
        row = db.execute("SELECT COUNT(*) AS total FROM cbom_logs WHERE user_id=?", (user_id,)).fetchone()
        return int(row["total"])

def _build_cbom_summary(rep: dict, fallback_hostname: str) -> dict:
    kex_q_level = None
    enc_q_level = None
    cbom_obj = rep.get("cbom") if isinstance(rep, dict) else None
    if isinstance(cbom_obj, dict) and isinstance(cbom_obj.get("components"), list):
        for comp in cbom_obj["components"]:
            cname = str(comp.get("name") or "")
            alg_p = (comp.get("cryptoProperties") or {}).get("algorithmProperties") or {}
            q_val = alg_p.get("nistQuantumSecurityLevel")
            if isinstance(q_val, int):
                if cname.startswith("Key Exchange:") and kex_q_level is None:
                    kex_q_level = q_val
                elif cname.startswith("Encryption:") and enc_q_level is None:
                    enc_q_level = q_val

    summary = {
        "hostname": rep.get("hostname") or fallback_hostname,
        "port": rep.get("port") or 443,
        "scan_depth": rep.get("scan_depth") or "fast",
        "tls_version": rep.get("tls_version"),
        "tls_versions": rep.get("tls_versions"),
        "supported_tls_versions": rep.get("supported_tls_versions"),
        "has_deprecated_tls": rep.get("has_deprecated_tls"),
        "cipher": rep.get("cipher"),
        "pqc": rep.get("pqc"),
        "nist_quantum_level": kex_q_level,
        "enc_quantum_level": enc_q_level,
        "timestamp": rep.get("timestamp"),
    }
    da = rep.get("deep_audit")
    if isinstance(da, dict):
        compact_certs = []
        for c in (da.get("certificates") or [])[:12]:
            if not isinstance(c, dict):
                continue
            pk = c.get("publicKey") or {}
            compact_certs.append({
                "subjectName": c.get("subjectName"),
                "issuerName": c.get("issuerName"),
                "notValidAfter": c.get("notValidAfter"),
                "expired": bool(c.get("expired")),
                "chainRole": c.get("chainRole") or "leaf",
                "signatureAlgorithm": c.get("signatureAlgorithm"),
                "publicKeyLabel": pk.get("label") or pk.get("algorithm"),
            })
        summary["deep_audit"] = {
            "duration_sec": da.get("duration_sec"),
            "total_ciphers": da.get("total_ciphers", 0),
            "unique_ciphers": da.get("unique_ciphers", 0),
            "weak_ciphers": da.get("weak_ciphers", 0),
            "weak_cipher_names": da.get("weak_cipher_names") or [],
            "ciphers_by_version": da.get("ciphers_by_version") or {},
            "supported_groups": da.get("supported_groups") or [],
            "cert_count": da.get("cert_count", len(compact_certs)),
            "dual_cert": bool(da.get("dual_cert")),
            "leaf_key_types": da.get("leaf_key_types") or [],
            "certificates": compact_certs,
        }
    return summary


def list_user_cboms(user_id: int, limit: int = 5000, offset: int = 0):
    import json
    import zlib
    limit = max(1, min(int(limit), 10000))
    offset = max(0, int(offset))
    with connect() as db:
        rows = db.execute("""
            SELECT l.id, l.hostname, l.requested_at, l.finished_at, l.outcome,
                   l.duration_seconds,
                   CASE WHEN r.cbom_id IS NULL THEN 0 ELSE 1 END AS has_report,
                   r.report_blob
            FROM cbom_logs l LEFT JOIN cbom_reports r ON r.cbom_id = l.id
            WHERE l.user_id = ?
              AND l.id IN (
                  SELECT MAX(id) FROM cbom_logs WHERE user_id = ? GROUP BY LOWER(hostname)
              )
            ORDER BY l.requested_at DESC, l.id DESC
            LIMIT ? OFFSET ?
        """, (user_id, user_id, limit, offset)).fetchall()
    result = []
    for row in rows:
        item = {
            "id": row["id"],
            "hostname": row["hostname"],
            "requested_at": row["requested_at"],
            "finished_at": row["finished_at"],
            "outcome": row["outcome"],
            "duration_seconds": row["duration_seconds"],
            "has_report": row["has_report"],
            "summary": None,
        }
        blob = row["report_blob"]
        if blob:
            try:
                rep = json.loads(zlib.decompress(bytes(blob)).decode("utf-8"))
                item["summary"] = _build_cbom_summary(rep, row["hostname"])
            except Exception:
                pass
        result.append(item)
    return result

def get_user_cbom_report(cbom_id: int, user_id: int):
    with connect() as db:
        row = db.execute("""
            SELECT l.id, l.hostname, l.requested_at, l.outcome,
                   r.report_blob
            FROM cbom_reports r JOIN cbom_logs l ON l.id = r.cbom_id
            WHERE r.cbom_id = ? AND l.user_id = ?
        """, (cbom_id, user_id)).fetchone()
        return dict(row) if row else None


def get_user_cbom_reports_bulk(cbom_ids: list[int], user_id: int) -> dict[int, dict]:
    import json
    import zlib
    clean_ids = [int(x) for x in cbom_ids if str(x).isdigit()][:5000]
    if not clean_ids:
        return {}
    out: dict[int, dict] = {}
    with connect() as db:
        for i in range(0, len(clean_ids), 500):
            chunk = clean_ids[i:i + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = db.execute(f"""
                SELECT l.id, r.report_blob
                FROM cbom_reports r JOIN cbom_logs l ON l.id = r.cbom_id
                WHERE l.user_id = ? AND r.cbom_id IN ({placeholders})
            """, (user_id, *chunk)).fetchall()
            for row in rows:
                blob = row["report_blob"]
                if not blob:
                    continue
                try:
                    out[int(row["id"])] = json.loads(zlib.decompress(bytes(blob)).decode("utf-8"))
                except Exception:
                    pass
    return out

def get_cbom_report_admin(cbom_id: int):
    with connect() as db:
        row = db.execute("""
            SELECT l.id, l.user_id, l.hostname, l.requested_at, l.outcome,
                   r.report_blob
            FROM cbom_reports r JOIN cbom_logs l ON l.id = r.cbom_id
            WHERE r.cbom_id = ?
        """, (cbom_id,)).fetchone()
        return dict(row) if row else None

def list_all_cboms(limit: int = 5000):
    import json
    import zlib
    limit = max(1, min(int(limit), 10000))
    with connect() as db:
        rows = db.execute("""
            SELECT l.id, l.user_id, l.hostname, l.requested_at, l.finished_at, l.outcome,
                   l.duration_seconds, l.error_detail,
                   CASE WHEN r.cbom_id IS NULL THEN 0 ELSE 1 END AS has_report,
                   r.report_blob
            FROM cbom_logs l LEFT JOIN cbom_reports r ON r.cbom_id = l.id
            WHERE l.id IN (
                SELECT MAX(id) FROM cbom_logs GROUP BY user_id, LOWER(hostname)
            )
            ORDER BY l.requested_at DESC, l.id DESC
            LIMIT ?
        """, (limit,)).fetchall()
    result = []
    for row in rows:
        item = {
            "id": row["id"],
            "user_id": row["user_id"],
            "hostname": row["hostname"],
            "requested_at": row["requested_at"],
            "finished_at": row["finished_at"],
            "outcome": row["outcome"],
            "duration_seconds": row["duration_seconds"],
            "error_detail": row["error_detail"],
            "has_report": row["has_report"],
            "summary": None,
        }
        blob = row["report_blob"]
        if blob:
            try:
                rep = json.loads(zlib.decompress(bytes(blob)).decode("utf-8"))
                item["summary"] = _build_cbom_summary(rep, row["hostname"])
            except Exception:
                pass
        result.append(item)
    return result

def delete_user_cbom(cbom_id: int, user_id: int) -> bool:
    with connect() as db:
        cur = db.execute("DELETE FROM cbom_logs WHERE id=? AND user_id=?", (cbom_id, user_id))
        return cur.rowcount == 1

def save_cbom_report(cbom_id: int, blob: bytes) -> None:
    with connect() as db:
        db.execute("""
            INSERT INTO cbom_reports(cbom_id,created_at,report_blob)
            VALUES(?,?,?)
            ON CONFLICT(cbom_id) DO UPDATE SET
                created_at=excluded.created_at,
                report_blob=excluded.report_blob
        """, (cbom_id, utc_now(), sqlite3.Binary(blob)))


