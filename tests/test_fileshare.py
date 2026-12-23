"""Tests for Expiring File-Share Service."""

import os
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import create_app
from db import FileDB
from sweeper import ExpirySweeper


def test_streaming_limit_atomic_one_download_and_safe_headers(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "files.db")
    app = create_app(blobs_dir, db, max_bytes=1024)
    client = app.test_client()

    # Reject oversize without leaving temp files on disk
    assert client.post("/upload", data=b"x" * 2048).status_code == 413
    assert list(blobs_dir.glob("*")) == []

    # Client-side AES-GCM encryption simulation (key stays client-side, never sent to server)
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    plaintext = b"<script>alert('xss')</script> top-secret-report"
    wire_blob = iv + AESGCM(key).encrypt(iv, plaintext, None)

    r = client.post("/upload?max_dl=1&ttl=60", data=wire_blob)
    assert r.status_code == 201
    fid = r.get_json()["id"]

    # Stored disk file must not contain readable plaintext
    stored_bytes = (blobs_dir / fid).read_bytes()
    assert b"top-secret-report" not in stored_bytes

    # 10 parallel downloads -> exactly 1 succeeds, 9 return 404, and exhausted blob is removed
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


def test_expired_access_deletes_immediately_and_quotas_enforced(tmp_path: Path):
    blobs_dir = tmp_path / "blobs"
    db = FileDB(tmp_path / "quota.db", max_total_bytes=500, max_uploads_per_ip=2)
    app = create_app(blobs_dir, db, max_bytes=1024)
    client = app.test_client()

    # Upload 300B, then another 300B -> exceeds 500B total storage quota (429)
    r1 = client.post("/upload?ttl=60&max_dl=5", data=b"A" * 300)
    assert r1.status_code == 201
    r2 = client.post("/upload?ttl=60&max_dl=5", data=b"B" * 300)
    assert r2.status_code == 429

    # Insert an already-expired blob and verify GET /f/<id> returns 404 AND unlinks the file
    exp_blob = blobs_dir / "expired_token_id_1234"
    exp_blob.write_bytes(b"stale")
    db.add("expired_token_id_1234", str(exp_blob), 5, time.time() - 5.0, 3, client_ip="10.0.0.9")
    resp = client.get("/f/expired_token_id_1234")
    assert resp.status_code == 404
    assert not exp_blob.exists()

    # Background sweeper thread cleans expired rows automatically
    b2 = blobs_dir / "sweep_target_id_1234"
    b2.write_bytes(b"bye")
    db.add("sweep_target_id_1234", str(b2), 3, time.time() - 1.0, 2, client_ip="10.0.0.8")
    sweeper = ExpirySweeper(db, interval_seconds=0.03)
    sweeper.start()
    time.sleep(0.1)
    sweeper.stop()
    assert not b2.exists()
