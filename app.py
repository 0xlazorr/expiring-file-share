"""Expiring File-Share service with chunk-streamed uploads, quotas, and safe download headers."""

import io
import math
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from flask import Flask, Response, jsonify, request, send_file

from db import FileDB, QuotaExceededError
from sweeper import ExpirySweeper

FILE_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{16,32}\Z")
STREAM_CHUNK = 65536
MIN_CIPHERTEXT_BYTES = 28  # 12-byte AES-GCM IV + 16-byte authentication tag
MAX_TTL_SECONDS = 7 * 86400.0
MAX_DOWNLOADS_LIMIT = 100

STRICT_HTML_CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"


def _parse_upload_params() -> tuple[float, int]:
    raw_ttl = request.args.get("ttl", "3600")
    raw_max_dl = request.args.get("max_dl", "1")
    try:
        ttl = float(raw_ttl)
    except ValueError as exc:
        raise ValueError("Invalid ttl") from exc
    if not math.isfinite(ttl) or ttl <= 0 or ttl > MAX_TTL_SECONDS:
        raise ValueError("ttl must be finite and within (0, 604800]")

    try:
        max_dl = int(raw_max_dl)
    except ValueError as exc:
        raise ValueError("Invalid max_dl") from exc
    if max_dl <= 0 or max_dl > MAX_DOWNLOADS_LIMIT:
        raise ValueError(f"max_dl must be between 1 and {MAX_DOWNLOADS_LIMIT}")

    return ttl, max_dl


def create_app(
    storage_dir: Path,
    db: FileDB,
    max_bytes: int = 5 * 1024 * 1024,
    *,
    sweeper_interval: float | None = None,
) -> Flask:
    static_dir = Path(__file__).resolve().parent / "static"
    app = Flask(__name__, static_folder=str(static_dir), static_url_path="/static")
    storage_dir.mkdir(parents=True, exist_ok=True)

    sweeper: ExpirySweeper | None = None
    if sweeper_interval is not None:
        sweeper = ExpirySweeper(db, interval_seconds=sweeper_interval)
        sweeper.start()
    app.extensions["sweeper"] = sweeper

    @app.get("/")
    def index_page():
        html = (static_dir / "index.html").read_text(encoding="utf-8")
        resp = Response(html, mimetype="text/html")
        resp.headers["Content-Security-Policy"] = STRICT_HTML_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/d/<file_id>")
    def decrypt_page(file_id: str):
        if not FILE_ID_RE.fullmatch(file_id):
            return Response("Invalid file ID", status=400)
        html = (static_dir / "decrypt.html").read_text(encoding="utf-8")
        resp = Response(html, mimetype="text/html")
        resp.headers["Content-Security-Policy"] = STRICT_HTML_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.post("/upload")
    def upload():
        content_len = request.content_length
        if content_len is not None and content_len > max_bytes:
            return jsonify({"error": "File too large"}), 413

        try:
            ttl, max_dl = _parse_upload_params()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        fd, tmp_path_str = tempfile.mkstemp(prefix=".upload_", dir=str(storage_dir))
        tmp_path = Path(tmp_path_str)
        dest: Path | None = None
        total = 0
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as out_f:
                while True:
                    chunk = request.stream.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        out_f.close()
                        tmp_path.unlink(missing_ok=True)
                        return jsonify({"error": "File too large"}), 413
                    out_f.write(chunk)
                out_f.flush()
                os.fsync(out_f.fileno())

            if total < MIN_CIPHERTEXT_BYTES:
                tmp_path.unlink(missing_ok=True)
                return jsonify({"error": "Encrypted payload too small (minimum 28 bytes)"}), 400

            file_id = secrets.token_urlsafe(16)
            dest = storage_dir / file_id
            client_ip = request.remote_addr or "127.0.0.1"
            os.replace(tmp_path, dest)
            try:
                db.add(file_id, str(dest), total, time.time() + ttl, max_dl, client_ip=client_ip)
            except Exception:
                dest.unlink(missing_ok=True)
                raise
            return jsonify({"id": file_id}), 201
        except QuotaExceededError as exc:
            tmp_path.unlink(missing_ok=True)
            if dest is not None:
                dest.unlink(missing_ok=True)
            return jsonify({"error": str(exc)}), 429
        except Exception:
            tmp_path.unlink(missing_ok=True)
            if dest is not None:
                dest.unlink(missing_ok=True)
            raise

    @app.get("/f/<file_id>")
    def download(file_id: str):
        if not FILE_ID_RE.fullmatch(file_id):
            return Response("Invalid file ID", status=400)

        claimed = db.claim_download(file_id)
        if claimed is None:
            return Response("Not found or expired", status=404)

        payload, _exhausted = claimed
        resp = send_file(
            io.BytesIO(payload),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"{file_id}.bin",
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    return app
