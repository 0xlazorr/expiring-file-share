# expiring-file-share

Browser-encrypted expiring file-share service with atomic SQLite download limits.

## Architecture

Encrypts files client-side with WebCrypto AES-GCM while keeping the key in the URL #fragment, streams ciphertext uploads to disk under per-IP and total storage quotas, enforces max-download limits via atomic SQLite UPDATE claims, and serves attachments with nosniff and sandboxed CSP headers.

## Usage & Verification

```bash
pytest -q tests/test_fileshare.py
```
