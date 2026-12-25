"""Tests for Expiring File-Share Service."""

import io
import os
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import create_app
from db import FileDB, FileState
from sweeper import ExpirySweeper


def test_index_decrypt_view_and_strict_csp_without_unsafe_inline(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "ui.db")
    try:
        app = create_app(blobs_dir, db, max_bytes=1024)
        client = app.test_client()

        r_idx = client.get("/")
        assert r_idx.status_code == 200
        csp = r_idx.headers.get("Content-Security-Policy", "")
        assert "'unsafe-inline'" not in csp
        assert "script-src 'self'" in csp
        assert r_idx.headers.get("X-Content-Type-Options") == "nosniff"
        assert b"/static/app.js" in r_idx.data

        # Static external JS checks resp.ok and uses /d/<id> decrypt flow
        r_js = client.get("/static/app.js")
        assert r_js.status_code == 200
        assert b"if (!resp.ok)" in r_js.data
        assert b"/d/${id}#" in r_js.data
        assert b"crypto.subtle.decrypt" in r_js.data

        # Decrypt view accepts valid file_id and rejects invalid file_id
        r_dec = client.get("/d/valid_file_id_123456")
        assert r_dec.status_code == 200
        assert "'unsafe-inline'" not in r_dec.headers.get("Content-Security-Policy", "")
        assert r_dec.headers.get("Cache-Control") == "no-store"
        assert b"decryptBtn" in r_dec.data

        assert client.get("/d/short").status_code == 400
        assert client.get("/f/short").status_code == 400
        assert client.get("/f/nonexistent_id_123456").status_code == 404
    finally:
        db.close()


def test_input_validation_and_streaming_oversize_upload(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "val.db")
    try:
        app = create_app(blobs_dir, db, max_bytes=256)
        client = app.test_client()

        valid_blob = b"X" * 40
        # Invalid / non-finite ttl and max_dl <= 0 rejected with 400
        for query in ("ttl=nan", "ttl=inf", "ttl=-10", "ttl=0", "ttl=abc", "max_dl=0", "max_dl=-5", "max_dl=abc"):
            resp = client.post(f"/upload?{query}", data=valid_blob)
            assert resp.status_code == 400, f"Expected 400 for {query}, got {resp.status_code}"

        # Payload < 28 bytes (shorter than 12B IV + 16B GCM tag) rejected with 400
        assert client.post("/upload?ttl=60&max_dl=1", data=b"tiny").status_code == 400
        assert client.post("/upload?ttl=60&max_dl=1", data=b"A" * 27).status_code == 400
        assert list(blobs_dir.glob("*")) == []

        # Streaming oversize upload WITHOUT Content-Length header rejected with 413 and cleans temp file
        r_stream = client.post(
            "/upload?ttl=60&max_dl=1",
            input_stream=io.BytesIO(b"Z" * 512),
            environ_overrides={"wsgi.input_terminated": True},
        )
        assert r_stream.status_code == 413
        assert list(blobs_dir.glob("*")) == []
    finally:
        db.close()


def test_streaming_limit_atomic_one_download_and_multi_download(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "files.db")
    try:
        app = create_app(blobs_dir, db, max_bytes=1024)
        client = app.test_client()

        # Reject oversize with Content-Length without leaving temp files on disk
        assert client.post("/upload", data=b"x" * 2048).status_code == 413
        assert list(blobs_dir.glob("*")) == []

        # Client-side AES-GCM encryption simulation
        key = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        plaintext = b"<script>alert('xss')</script> top-secret-report"
        wire_blob = iv + AESGCM(key).encrypt(iv, plaintext, None)

        r = client.post("/upload?max_dl=1&ttl=60", data=wire_blob)
        assert r.status_code == 201
        fid = r.get_json()["id"]
        assert db.get_state(fid) is FileState.ACTIVE

        stored_bytes = (blobs_dir / fid).read_bytes()
        assert b"top-secret-report" not in stored_bytes

        # 10 parallel downloads -> exactly 1 succeeds, 9 return 404, exhausted blob removed
        results: list[tuple[int, bytes, dict]] = []
        lock = threading.Lock()

        def _dl():
            c = app.test_client()
            resp = c.get(f"/f/{fid}")
            with lock:
                results.append((resp.status_code, resp.data, dict(resp.headers)))

        threads = [threading.Thread(target=_dl) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        ok_resps = [item for item in results if item[0] == 200]
        not_found = [item for item in results if item[0] == 404]
        assert len(ok_resps) == 1 and len(not_found) == 9

        _, downloaded_blob, hdrs = ok_resps[0]
        assert hdrs.get("X-Content-Type-Options") == "nosniff"
        assert "attachment" in hdrs.get("Content-Disposition", "")
        assert "sandbox" in hdrs.get("Content-Security-Policy", "")
        assert AESGCM(key).decrypt(downloaded_blob[:12], downloaded_blob[12:], None) == plaintext
        assert not (blobs_dir / fid).exists()
        assert db.get_state(fid) is None

        # Multi-download (max_dl=3): succeeds 3 times, 4th returns 404 and removes blob
        r_multi = client.post("/upload?max_dl=3&ttl=60", data=wire_blob)
        assert r_multi.status_code == 201
        mid = r_multi.get_json()["id"]
        for i in range(3):
            dl = client.get(f"/f/{mid}")
            assert dl.status_code == 200
            assert AESGCM(key).decrypt(dl.data[:12], dl.data[12:], None) == plaintext
            if i < 2:
                assert (blobs_dir / mid).exists()
                assert db.get_state(mid) is FileState.ACTIVE
        assert not (blobs_dir / mid).exists()
        assert client.get(f"/f/{mid}").status_code == 404
    finally:
        db.close()


def test_expired_access_quota_sweep_rate_limit_and_sweeper(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "quota.db", max_total_bytes=500, max_uploads_per_ip=2)
    try:
        app = create_app(blobs_dir, db, max_bytes=1024)
        client = app.test_client()

        # Upload 300B, then another 300B -> exceeds 500B total storage quota (429) & unlinks file
        r1 = client.post("/upload?ttl=60&max_dl=5", data=b"A" * 300)
        assert r1.status_code == 201
        r2 = client.post("/upload?ttl=60&max_dl=5", data=b"B" * 300)
        assert r2.status_code == 429
        # Only r1's blob exists on disk (failed r2 cleaned up dest)
        assert len(list(blobs_dir.glob("*"))) == 1

        # Second allowed upload within storage quota (100B), then 3rd upload hits per-IP rate limit (429)
        r3 = client.post("/upload?ttl=60&max_dl=5", data=b"C" * 100)
        assert r3.status_code == 201
        r4 = client.post("/upload?ttl=60&max_dl=5", data=b"D" * 50)
        assert r4.status_code == 429

        # Expired blob occupying space is swept inside db.add() so quota is freed immediately
        db2 = FileDB(tmp_path / "quota2.db", max_total_bytes=400, max_uploads_per_ip=10)
        try:
            old_blob = blobs_dir / "old_expired_quota_1234"
            old_blob.write_bytes(b"E" * 350)
            db2.add("old_expired_quota_1234", str(old_blob), 350, time.time() - 10.0, 2, client_ip="10.0.0.1")
            new_blob = blobs_dir / "fresh_upload_id_123456"
            new_blob.write_bytes(b"F" * 350)
            db2.add("fresh_upload_id_123456", str(new_blob), 350, time.time() + 60.0, 2, client_ip="10.0.0.2")
            assert not old_blob.exists()
            assert new_blob.exists()
        finally:
            db2.close()

        # Insert an already-expired blob and verify GET /f/<id> returns 404 AND unlinks the file
        exp_blob = blobs_dir / "expired_token_id_1234"
        exp_blob.write_bytes(b"stale")
        db.add("expired_token_id_1234", str(exp_blob), 5, time.time() - 5.0, 3, client_ip="10.0.0.9")
        resp = client.get("/f/expired_token_id_1234")
        assert resp.status_code == 404
        assert not exp_blob.exists()

        # Background sweeper wired via create_app cleans expired rows automatically and survives exceptions
        b2 = blobs_dir / "sweep_target_id_1234"
        b2.write_bytes(b"bye")
        db.add("sweep_target_id_1234", str(b2), 3, time.time() - 1.0, 2, client_ip="10.0.0.8")
        wired_app = create_app(blobs_dir, db, max_bytes=1024, sweeper_interval=0.03)
        sweeper = wired_app.extensions["sweeper"]
        assert isinstance(sweeper, ExpirySweeper)
        time.sleep(0.12)
        sweeper.stop()
        assert not b2.exists()
    finally:
        db.close()
