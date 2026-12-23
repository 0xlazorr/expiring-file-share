"""Expiring File-Share service with chunk-streamed uploads, quotas, and safe download headers."""

import io
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from flask import Flask, Response, jsonify, request, send_file

from db import FileDB, QuotaExceededError

FILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,32}$")
STREAM_CHUNK = 65536


def create_app(storage_dir: Path, db: FileDB, max_bytes: int = 5 * 1024 * 1024) -> Flask:
    static_dir = Path(__file__).resolve().parent / "static"
    app = Flask(__name__, static_folder=str(static_dir))
    storage_dir.mkdir(parents=True, exist_ok=True)

    @app.get("/")
    def index_page():
        html = (static_dir / "index.html").read_text(encoding="utf-8")
        resp = Response(html, mimetype="text/html")
        resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.post("/upload")
    def upload():
        content_len = request.content_length
        if content_len is not None and content_len > max_bytes:
            return jsonify({"error": "File too large"}), 413

        try:
            ttl = min(7 * 86400.0, max(1.0, float(request.args.get("ttl", 3600))))
            max_dl = min(100, max(1, int(request.args.get("max_dl", 1))))
        except ValueError:
            return jsonify({"error": "Invalid ttl or max_dl"}), 400

        fd, tmp_path_str = tempfile.mkstemp(prefix=".upload_", dir=str(storage_dir))
        tmp_path = Path(tmp_path_str)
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

            file_id = secrets.token_urlsafe(16)
            dest = storage_dir / file_id
            client_ip = request.remote_addr or "127.0.0.1"
            db.add(file_id, str(dest), total, time.time() + ttl, max_dl, client_ip=client_ip)
            os.replace(tmp_path, dest)
            return jsonify({"id": file_id}), 201
        except QuotaExceededError as exc:
            tmp_path.unlink(missing_ok=True)
            return jsonify({"error": str(exc)}), 429
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    @app.get("/f/<file_id>")
    def download(file_id: str):
        if not FILE_ID_RE.match(file_id):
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
        return resp

    return app
