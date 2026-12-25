# expiring-file-share

Browser-encrypted expiring file-share service with atomic SQLite download limits.

## Architecture

Encrypts files client-side with WebCrypto AES-GCM via external `static/app.js` while keeping the key in the URL `#fragment`, serves a browser decrypt view at `/d/<file_id>` under strict CSP without `'unsafe-inline'`, streams ciphertext uploads to disk under per-IP and total storage quotas, enforces max-download limits via atomic SQLite claims and an explicit `FileState` FSM, and serves raw downloads at `/f/<file_id>` with `nosniff` and sandboxed CSP headers.

## Usage & Verification

```bash
pytest -q tests/test_fileshare.py
```
