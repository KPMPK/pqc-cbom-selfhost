"""HTTP server, SSO authorization gate, local admin UI, and PQC CBOM API."""

from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import database, cbom, pqc_db, pqc_recon, recon_crypto

STATIC = Path(__file__).parent / "static"
MAX_REQUEST_BODY = 262_144
SCAN_LOCK = threading.BoundedSemaphore(6)
ADMIN_COOKIE = "__Host-pqc_admin"


def load_session_secret() -> str:
    value = os.getenv("ADMIN_SESSION_SECRET", "")
    secret_path = os.getenv("ADMIN_SESSION_SECRET_FILE", "")
    if not value and secret_path:
        try:
            value = Path(secret_path).read_text(encoding="utf-8").strip()
        except OSError:
            value = ""
    return value


SESSION_SECRET = load_session_secret()
STANDALONE_MODE = os.getenv("STANDALONE_PQC", "").strip().lower() in ("1", "true", "yes")
DEV_AUTH_EMAIL = os.getenv("DEV_AUTH_EMAIL", "").strip().lower()
LOGIN_ATTEMPTS: dict[str, list[float]] = {}
LOGIN_LOCK = threading.Lock()
CBOM_BATCH_TRACKER: dict[int, list[int]] = {}
CBOM_BATCH_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "F5PQCReadinessCBOM/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.client_address[0]} - {fmt % args}")

    def send_json(self, status: int, payload: dict, headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), fullscreen=()")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_json(self, max_length: int = MAX_REQUEST_BODY) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > max_length:
            raise ValueError("invalid content length")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def sso_user(self):
        email = self.headers.get("X-Auth-Request-Email", "").strip().lower()
        if not email and DEV_AUTH_EMAIL:
            email = DEV_AUTH_EMAIL
        if not email and STANDALONE_MODE:
            return database.record_standalone_user("standalone@pqc.local")
        if not email or "@" not in email:
            return None
        return database.record_login(email)

    def cookie_value(self, name: str) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        return cookie[name].value if name in cookie else ""

    def admin_session(self):
        token = self.cookie_value(ADMIN_COOKIE)
        return (database.get_admin_session(token), token) if token else (None, "")

    def csrf_for(self, token: str) -> str:
        return hmac.new(SESSION_SECRET.encode(), token.encode(), hashlib.sha256).hexdigest()

    def require_admin(self, csrf: bool = False):
        session, token = self.admin_session()
        if not session:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "กรุณาเข้าสู่ระบบผู้ดูแล"})
            return None
        if csrf and not hmac.compare_digest(
            self.headers.get("X-CSRF-Token", ""), self.csrf_for(token)
        ):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF validation failed"})
            return None
        return session

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path in ("/api/pqc-console/login", "/api/wss-console/login"):
            self.admin_login()
        elif path in ("/api/pqc-console/logout", "/api/wss-console/logout"):
            self.admin_logout()
        elif (path.startswith("/api/pqc-console/users/") or path.startswith("/api/wss-console/users/")) and path.endswith("/status"):
            self.admin_set_status(path)
        elif path == "/api/access-request":
            self.request_access()
        elif path in ("/api/pqc/recon/jobs", "/api/pqc/recon/import"):
            self.pqc_recon_submit()
        elif path in ("/api/recon/key", "/api/pqc/recon/key"):
            self.recon_set_key()
        elif path in ("/api/recon/key/test", "/api/pqc/recon/key/test", "/api/pqc/recon/test-key"):
            self.recon_test_key()
        elif path.startswith("/api/pqc/recon/jobs/") and path.endswith("/rescan"):
            self.pqc_recon_rescan(path)
        elif path == "/api/pqc/cbom":
            self.generate_cbom_endpoint()
        elif path == "/api/pqc/cbom/batch":
            self.generate_cbom_batch_endpoint()
        elif path == "/api/pqc/cbom/bulk-reports":
            self.get_own_cboms_bulk()
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        path = urlsplit(self.path).path
        if path in ("/api/recon/key", "/api/pqc/recon/key"):
            self.recon_delete_key()
        elif path.startswith("/api/pqc/recon/jobs/"):
            self.pqc_recon_delete(path)
        elif path.startswith("/api/pqc-console/users/") or path.startswith("/api/wss-console/users/"):
            self.admin_delete_user(path)
        elif path.startswith("/api/pqc/cbom/"):
            self.delete_own_cbom(path)
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def admin_delete_user(self, path: str) -> None:
        admin = self.require_admin(csrf=True)
        if not admin:
            return
        try:
            user_id = int(path.split("/")[4])
        except (IndexError, ValueError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid user id"})
            return
        if database.delete_user(user_id):
            self.send_json(HTTPStatus.OK, {"deleted": True})
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "ไม่พบผู้ใช้"})

    def admin_login(self) -> None:
        ip = self.client_address[0]
        now = time.monotonic()
        with LOGIN_LOCK:
            attempts = [x for x in LOGIN_ATTEMPTS.get(ip, []) if now - x < 300]
            LOGIN_ATTEMPTS[ip] = attempts
            if len(attempts) >= 10:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "ลองเข้าสู่ระบบมากเกินไป กรุณารอ 5 นาที"})
                return
        try:
            data = self.read_json()
            admin = database.verify_admin(str(data.get("username", "")), str(data.get("password", "")))
        except (ValueError, json.JSONDecodeError):
            admin = None
        if not admin:
            with LOGIN_LOCK:
                LOGIN_ATTEMPTS.setdefault(ip, []).append(now)
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"})
            return
        with LOGIN_LOCK:
            LOGIN_ATTEMPTS.pop(ip, None)
        token = database.create_admin_session(admin["id"])
        cookie = f"{ADMIN_COOKIE}={token}; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Strict"
        self.send_json(HTTPStatus.OK, {
            "username": admin["username"], "csrfToken": self.csrf_for(token)
        }, {"Set-Cookie": cookie})

    def admin_logout(self) -> None:
        session, token = self.admin_session()
        if session:
            if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), self.csrf_for(token)):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF validation failed"})
                return
            database.delete_admin_session(token)
        self.send_json(HTTPStatus.OK, {"ok": True}, {
            "Set-Cookie": f"{ADMIN_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
            "Clear-Site-Data": '"cache", "cookies", "storage"'
        })

    def admin_set_status(self, path: str) -> None:
        admin = self.require_admin(csrf=True)
        if not admin:
            return
        try:
            user_id = int(path.split("/")[4])
            status = str(self.read_json().get("status", ""))
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "ข้อมูลไม่ถูกต้อง"})
            return
        if not database.set_user_status(user_id, status, admin["username"]):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "ไม่พบผู้ใช้หรือสถานะไม่ถูกต้อง"})
            return
        self.send_json(HTTPStatus.OK, {"ok": True})

    def request_access(self) -> None:
        user = self.sso_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Google SSO session not found. Please sign in again."})
            return
        if user["status"] == "blocked":
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "This account has been suspended. Please contact the administrator."})
            return
        try:
            company = self.read_json().get("company", "")
            if not isinstance(company, str):
                raise ValueError
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Please select a valid organization."})
            return
        updated = database.request_access(user["id"], company)
        if not updated:
            self.send_json(HTTPStatus.BAD_REQUEST, {
                "error": "Please select a company or organization from the list."
            })
            return
        self.send_json(HTTPStatus.OK, updated)

    def recon_user(self):
        user = self.require_user()
        if user and not user.get("company"):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Please select your organization before starting Recon."})
            return None
        return user

    def is_allowed_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin or origin in ["https://wss.cybersec-th.cloud", "https://pqc.cybersec-th.cloud"]:
            return True
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").strip().lower()
        origin_host = (urlsplit(origin).netloc or "").strip().lower()
        if host and origin_host == host:
            return True
        return False

    def valid_recon_mutation(self):
        return (self.headers.get("Sec-Fetch-Site") != "cross-site"
                and self.is_allowed_origin())

    def recon_set_key(self):
        user = self.recon_user()
        if not user:
            return
        if (self.headers.get("Content-Type", "").split(";")[0] != "application/json"
                or not self.valid_recon_mutation()):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin or content type"})
            return
        try:
            data = self.read_json()
            key = str(data.get("key", "")).strip()
            if not key:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter a valid F5 Recon API Key."})
                return
            if data.get("verify", True):
                try:
                    pqc_recon.call("GET", "assets?limit=1", key)
                except pqc_recon.ReconError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            from .recon_crypto import encrypt_key
            encrypted = encrypt_key(key)
            database.set_user_recon_key(user["id"], encrypted)
            byok = pqc_recon.user_byok_info(user["id"])
            self.send_json(HTTPStatus.OK, {"ok": True, "configured": byok["configured"], "updated_at": byok["updated_at"]})
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request format."})

    def recon_test_key(self):
        user = self.recon_user()
        if not user:
            return
        if (self.headers.get("Content-Type", "").split(";")[0] != "application/json"
                or not self.valid_recon_mutation()):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin or content type"})
            return
        try:
            data = self.read_json()
            key = str(data.get("key", "")).strip()
            if not key:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter a valid F5 Recon API Key."})
                return
            try:
                pqc_recon.call("GET", "assets?limit=1", key)
            except pqc_recon.ReconError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.send_json(HTTPStatus.OK, {"ok": True, "valid": True})
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request format."})

    def recon_delete_key(self):
        user = self.recon_user()
        if not user:
            return
        if not self.valid_recon_mutation():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin"})
            return
        database.set_user_recon_key(user["id"], None)
        self.send_json(HTTPStatus.OK, {"ok": True, "configured": False})

    def pqc_recon_rescan(self, path):
        user = self.recon_user()
        if not user:
            return
        if not self.valid_recon_mutation():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin"})
            return
        try:
            value = path.rstrip("/").split("/")[-2]
            mode = None
            if int(self.headers.get("Content-Length", "0") or "0") > 0:
                try:
                    body = self.read_json()
                    mode = body.get("mode")
                except Exception:
                    mode = None
            if STANDALONE_MODE:
                mode = "heyhack"
            self.send_json(HTTPStatus.ACCEPTED, {"job": pqc_recon.rescan(user["id"], value, mode=mode)})
        except pqc_recon.ReconError as exc:
            self.send_json(exc.status, {"error": str(exc), "code": exc.code})

    def pqc_recon_delete(self, path):
        user = self.recon_user()
        if not user:
            return
        if not self.valid_recon_mutation():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin"})
            return
        try:
            value = path.rstrip("/").split("/")[-1]
            query = parse_qs(urlsplit(self.path).query)
            raw_remote = (query.get("delete_remote", ["false"])[0] or "").strip().lower()
            delete_remote = raw_remote in ("1", "true", "yes")
            self.send_json(HTTPStatus.OK, pqc_recon.delete_job(user["id"], value, delete_remote=delete_remote))
        except pqc_recon.ReconError as exc:
            self.send_json(exc.status, {"error": str(exc), "code": exc.code})

    def pqc_recon_submit(self):
        user = self.recon_user()
        if not user:
            return
        if (self.headers.get("Content-Type", "").split(";")[0] != "application/json"
                or self.headers.get("Sec-Fetch-Site") == "cross-site"
                or not self.is_allowed_origin()):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid request origin or content type"})
            return
        try:
            data = self.read_json()
            req_mode = "heyhack" if STANDALONE_MODE else data.get("mode", "heyhack")
            job, reused = pqc_recon.submit(
                user["id"],
                data.get("domain"),
                data.get("authorized"),
                import_existing=urlsplit(self.path).path == "/api/pqc/recon/import",
                mode=req_mode,
                ports=data.get("ports"),
            )
            self.send_json(HTTPStatus.OK if reused else HTTPStatus.ACCEPTED, {"job": job, "reused": reused})
        except pqc_recon.ReconError as exc:
            self.send_json(exc.status, {"error": str(exc), "code": exc.code})
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request payload format."})

    def require_user(self):
        """Resolve the SSO caller and apply the access gate."""
        user = self.sso_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Google SSO session not found. Please sign in again."})
            return None
        if user["status"] != "allowed":
            self.send_json(HTTPStatus.FORBIDDEN, {
                "error": "Your account has not been approved by the administrator yet.", "status": user["status"],
            })
            return None
        return user

    @staticmethod
    def scan_id_from(path: str):
        tail = path.rstrip("/").rsplit("/", 1)[-1]
        return int(tail) if tail.isdigit() else None

    def query_int(self, query: dict, key: str, default: int) -> int:
        try:
            return int(query.get(key, [str(default)])[0])
        except (ValueError, IndexError):
            return default

    def generate_cbom_endpoint(self) -> None:
        user = self.require_user()
        if not user:
            return
        try:
            data = self.read_json()
            uri = data.get("uri", "")
            if not isinstance(uri, str):
                raise ValueError("uri must be a string")
            scan_depth = "deep" if str(data.get("scan_depth", "fast")).strip().lower() == "deep" else "fast"
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        cbom_id = pqc_db.begin_cbom(user["id"], uri)
        started = time.monotonic()
        if not SCAN_LOCK.acquire(blocking=False):
            pqc_db.finish_cbom(cbom_id, "busy", 0, error="scanner busy")
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {
                "error": "มีงานสร้าง CBOM กำลังทำงานอยู่ กรุณารอให้เสร็จก่อน"
            })
            return
        try:
            report = cbom.generate_cbom(uri, scan_depth=scan_depth)
            pqc_db.finish_cbom(cbom_id, "success", time.monotonic() - started)
            try:
                blob = zlib.compress(json.dumps(report, ensure_ascii=False).encode("utf-8"), 6)
                pqc_db.save_cbom_report(cbom_id, blob)
            except Exception as exc:
                print(f"history save failed for cbom {cbom_id}: {type(exc).__name__}: {exc}")
            report["cbom_id"] = cbom_id
            self.send_json(HTTPStatus.OK, report)
        except Exception as exc:
            print(f"cbom error: {type(exc).__name__}: {exc}")
            pqc_db.finish_cbom(cbom_id, "error", time.monotonic() - started, error=type(exc).__name__)
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {
                "error": "สร้าง CBOM ไม่สำเร็จ อาจเกิดจาก TLS, network หรือปลายทางปฏิเสธการเชื่อมต่อ",
                "detail": type(exc).__name__,
            })
        finally:
            SCAN_LOCK.release()

    def cbom_queue_summary(self, user_id: int) -> dict:
        with CBOM_BATCH_LOCK:
            tracked_ids = list(CBOM_BATCH_TRACKER.get(user_id, []))
        rows = pqc_db.get_cbom_rows_by_ids(user_id, tracked_ids) if tracked_ids else []
        if not rows:
            return {
                "active": False,
                "total": 0,
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "running": 0,
                "queued": 0,
                "current_hostname": "",
                "queued_hostnames": [],
            }
        running_rows = [r for r in rows if r["outcome"] == "running"]
        queued_rows = [r for r in rows if r["outcome"] == "queued"]
        succeeded_rows = [r for r in rows if r["outcome"] == "success"]
        failed_rows = [r for r in rows if r["outcome"] not in ("running", "queued", "success")]
        total = len(rows)
        completed = len(succeeded_rows) + len(failed_rows)
        active = bool(running_rows or queued_rows)
        current_hostname = (
            running_rows[0]["hostname"] if running_rows
            else (queued_rows[0]["hostname"] if queued_rows else "")
        )
        return {
            "active": active,
            "total": total,
            "completed": completed,
            "succeeded": len(succeeded_rows),
            "failed": len(failed_rows),
            "running": len(running_rows),
            "queued": len(queued_rows),
            "current_hostname": current_hostname,
            "queued_hostnames": [r["hostname"] for r in queued_rows],
        }

    def generate_cbom_batch_endpoint(self) -> None:
        user = self.require_user()
        if not user:
            return
        try:
            data = self.read_json()
            uris = data.get("uris", [])
            if not isinstance(uris, list):
                raise ValueError("uris must be a list")
            seen_uris: set[str] = set()
            clean_uris: list[str] = []
            for u in uris:
                if isinstance(u, str) and u.strip():
                    key = u.strip().lower()
                    if key not in seen_uris:
                        seen_uris.add(key)
                        clean_uris.append(u.strip())
            if not clean_uris:
                raise ValueError("Please select at least 1 endpoint")
            clean_uris = clean_uris[:5000]
            scan_depth = "deep" if str(data.get("scan_depth", "fast")).strip().lower() == "deep" else "fast"
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        queued_items: list[tuple[int, str]] = []
        for uri in clean_uris:
            cid = pqc_db.enqueue_cbom(user["id"], uri)
            queued_items.append((cid, uri))

        new_ids = [cid for cid, _ in queued_items]
        with CBOM_BATCH_LOCK:
            existing_ids = CBOM_BATCH_TRACKER.get(user["id"], [])
            existing_rows = pqc_db.get_cbom_rows_by_ids(user["id"], existing_ids) if existing_ids else []
            still_running = any(r["outcome"] in ("queued", "running") for r in existing_rows)
            if still_running:
                CBOM_BATCH_TRACKER[user["id"]] = existing_ids + new_ids
            else:
                CBOM_BATCH_TRACKER[user["id"]] = new_ids

        def scan_single_item(user_id: int, cbom_id: int, uri: str, depth: str) -> None:
            SCAN_LOCK.acquire()
            started = time.monotonic()
            try:
                existing = pqc_db.get_cbom_rows_by_ids(user_id, [cbom_id])
                if not existing:
                    return
                pqc_db.start_cbom(cbom_id)
                report = cbom.generate_cbom(uri, scan_depth=depth)
                pqc_db.finish_cbom(cbom_id, "success", time.monotonic() - started)
                try:
                    blob = zlib.compress(json.dumps(report, ensure_ascii=False).encode("utf-8"), 6)
                    pqc_db.save_cbom_report(cbom_id, blob)
                except Exception as exc:
                    print(f"history save failed for cbom {cbom_id}: {type(exc).__name__}: {exc}")
            except Exception as exc:
                print(f"cbom batch error for {uri}: {type(exc).__name__}: {exc}")
                pqc_db.finish_cbom(cbom_id, "error", time.monotonic() - started, error=type(exc).__name__)
            finally:
                SCAN_LOCK.release()

        def batch_worker(user_id, items_to_scan, depth):
            workers = 3 if depth == "deep" else 6
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(scan_single_item, user_id, cbom_id, uri, depth) for cbom_id, uri in items_to_scan]
                for fut in futures:
                    try:
                        fut.result()
                    except Exception:
                        pass

        threading.Thread(target=batch_worker, args=(user["id"], queued_items, scan_depth), daemon=True).start()

        self.send_json(HTTPStatus.ACCEPTED, {
            "message": f"Queued {len(queued_items)} endpoints for Asset Inventory generation",
            "queued_ids": new_ids,
            "queue": self.cbom_queue_summary(user["id"]),
        })

    def list_own_cboms(self, parsed) -> None:
        user = self.require_user()
        if not user:
            return
        query = parse_qs(parsed.query)
        offset = max(0, self.query_int(query, "offset", 0))
        self.send_json(HTTPStatus.OK, {
            "cboms": pqc_db.list_user_cboms(user["id"], self.query_int(query, "limit", 5000), offset),
            "total": pqc_db.count_user_cboms(user["id"]),
            "offset": offset,
            "queue": self.cbom_queue_summary(user["id"]),
        })

    def get_own_cbom(self, path: str) -> None:
        user = self.require_user()
        if not user:
            return
        cbom_id = self.scan_id_from(path)
        if cbom_id is None:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid CBOM ID"})
            return
        row = pqc_db.get_user_cbom_report(cbom_id, user["id"])
        if not row:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "CBOM report not found"})
            return
        try:
            report = json.loads(zlib.decompress(bytes(row["report_blob"])).decode("utf-8"))
        except Exception as exc:
            print(f"history restore failed for cbom {cbom_id}: {type(exc).__name__}: {exc}")
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Failed to read stored CBOM report"})
            return
        self.send_json(HTTPStatus.OK, {
            "cbom_id": cbom_id, "report": report,
        })

    def get_own_cboms_bulk(self) -> None:
        user = self.require_user()
        if not user:
            return
        try:
            data = self.read_json()
            ids = data.get("ids", [])
            if not isinstance(ids, list):
                raise ValueError("ids must be a list")
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        reports = pqc_db.get_user_cbom_reports_bulk(ids, user["id"])
        self.send_json(HTTPStatus.OK, {"reports": reports})

    def delete_own_cbom(self, path: str) -> None:
        user = self.require_user()
        if not user:
            return
        cbom_id = self.scan_id_from(path)
        if cbom_id is None:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "รหัส CBOM ไม่ถูกต้อง"})
            return
        if pqc_db.delete_user_cbom(cbom_id, user["id"]):
            self.send_json(HTTPStatus.OK, {"deleted": True, "cbom_id": cbom_id})
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "ไม่พบ CBOM นี้ในบัญชีของคุณ"})

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/healthz":
            self.send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path == "/api/me":
            user = self.sso_user()
            if not user:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Google SSO session not found. Please sign in again."})
            else:
                payload = dict(user)
                payload["standalone"] = bool(STANDALONE_MODE)
                self.send_json(HTTPStatus.OK, payload)
            return
        if path in ("/api/pqc-console/session", "/api/wss-console/session"):
            session, token = self.admin_session()
            if not session:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"authenticated": False})
            else:
                self.send_json(HTTPStatus.OK, {
                    "authenticated": True, "username": session["username"],
                    "csrfToken": self.csrf_for(token),
                })
            return
        if path in ("/api/pqc-console/users", "/api/wss-console/users"):
            if not self.require_admin():
                return
            status = parse_qs(parsed.query).get("status", [None])[0]
            self.send_json(HTTPStatus.OK, {"users": database.list_users(status)})
            return
        if path in ("/api/pqc-console/pqc/cbom", "/api/wss-console/pqc/cbom"):
            if not self.require_admin():
                return
            limit = self.query_int(parse_qs(parsed.query), "limit", 5000)
            users_by_id = {u["id"]: u for u in database.list_users()}
            items = pqc_db.list_all_cboms(limit=limit)
            for item in items:
                u = users_by_id.get(item.get("user_id")) or {}
                item["email"] = u.get("email") or f"User #{item.get('user_id')}"
                item["company"] = u.get("company") or "ยังไม่ระบุ"
            self.send_json(HTTPStatus.OK, {"cboms": items})
            return
        if path.startswith("/api/pqc-console/pqc/cbom/") or path.startswith("/api/wss-console/pqc/cbom/"):
            if not self.require_admin():
                return
            cbom_id = self.scan_id_from(path)
            if cbom_id is None:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "รหัส CBOM ไม่ถูกต้อง"})
                return
            row = pqc_db.get_cbom_report_admin(cbom_id)
            if not row:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "ไม่พบรายงาน CBOM นี้"})
                return
            try:
                report = json.loads(zlib.decompress(bytes(row["report_blob"])).decode("utf-8"))
            except Exception as exc:
                print(f"admin history restore failed for cbom {cbom_id}: {type(exc).__name__}: {exc}")
                self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "อ่านรายงาน CBOM ที่บันทึกไว้ไม่สำเร็จ"})
                return
            self.send_json(HTTPStatus.OK, {"cbom_id": cbom_id, "report": report})
            return
        if path in ("/api/pqc-console/pqc/recon", "/api/wss-console/pqc/recon"):
            if not self.require_admin():
                return
            limit = self.query_int(parse_qs(parsed.query), "limit", 500)
            users_by_id = {u["id"]: u for u in database.list_users()}
            jobs = pqc_recon.all_jobs(limit=limit)
            for job in jobs:
                u = users_by_id.get(job.get("user_id")) or {}
                job["email"] = u.get("email") or f"User #{job.get('user_id')}"
                job["company"] = u.get("company") or "ยังไม่ระบุ"
            self.send_json(HTTPStatus.OK, {"jobs": jobs})
            return
        if path == "/api/pqc/recon/jobs":
            user = self.recon_user()
            if user:
                byok_info = pqc_recon.user_byok_info(user["id"])
                self.send_json(HTTPStatus.OK, {
                    "jobs": pqc_recon.jobs(user["id"]),
                    "configured": True,
                    "native_available": not STANDALONE_MODE,
                    "byok_configured": byok_info["configured"],
                    "byok_updated_at": byok_info["updated_at"],
                    "heyhack_available": bool(byok_info["configured"]),
                })
            return
        if path in ("/api/recon/key", "/api/pqc/recon/key"):
            user = self.recon_user()
            if user:
                byok_info = pqc_recon.user_byok_info(user["id"])
                self.send_json(HTTPStatus.OK, {
                    "configured": byok_info["configured"],
                    "updated_at": byok_info["updated_at"],
                })
            return
        if path == "/api/pqc/cbom":
            self.list_own_cboms(parsed)
            return
        if path.startswith("/api/pqc/cbom/"):
            self.get_own_cbom(path)
            return
        if path in ("/pqc-console", "/wss-console", "/wss-console.html"):
            path = "/pqc-console.html"
        elif path == "/wss-console.js":
            path = "/pqc-console.js"
        elif path == "/login":
            if STANDALONE_MODE:
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/")
                self.end_headers()
                return
            path = "/landing.html"
        elif path in ("/", "/index.html", "/pqc"):
            path = "/pqc.html"
        self.serve_static(path)

    def serve_static(self, path: str) -> None:
        candidate = (STATIC / path.lstrip("/")).resolve()
        if STATIC.resolve() not in candidate.parents or not candidate.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = candidate.read_bytes()
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if content_type.startswith("text/") else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), fullscreen=()")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def main() -> None:
    global SESSION_SECRET, STANDALONE_MODE
    if STANDALONE_MODE or len(SESSION_SECRET) < 32:
        SESSION_SECRET = recon_crypto._load_or_create_standalone_secret()
        STANDALONE_MODE = True
        print("Running in standalone On-Premise PQC mode (no Google SSO)")
    database.initialise()
    pqc_db.init()
    if database.bootstrap_admin_from_secret():
        print("Created initial local administrator from mounted secret")
    pqc_recon.start_worker()
    ThreadingHTTPServer.request_queue_size = 128
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    print("F5 PQC Readiness & CBOM Generator listening on http://0.0.0.0:8080")
    server.serve_forever()


if __name__ == "__main__":
    main()

