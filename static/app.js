"use strict";

function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function encryptAndUpload(file) {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = await file.arrayBuffer();
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain)
  );

  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv, 0);
  blob.set(ct, iv.length);

  const resp = await fetch("/upload?max_dl=1&ttl=3600", {
    method: "POST",
    body: blob,
  });
  if (!resp.ok) {
    let detail = `Upload failed (HTTP ${resp.status})`;
    try {
      const err = await resp.json();
      if (err && err.error) detail = err.error;
    } catch (_) {}
    throw new Error(detail);
  }
  const { id } = await resp.json();
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  // Key lives exclusively in URL #fragment and is never transmitted to the server.
  return `${location.origin}/d/${id}#${toBase64Url(rawKey)}`;
}

async function fetchAndDecrypt() {
  const match = /^\/d\/([A-Za-z0-9_-]{16,32})$/.exec(location.pathname);
  if (!match) {
    throw new Error("Invalid share link path");
  }
  const fileId = match[1];
  const fragment = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!fragment) {
    throw new Error("Missing decryption key in URL fragment");
  }
  const rawKey = fromBase64Url(fragment);
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );

  const resp = await fetch(`/f/${fileId}`, { method: "GET" });
  if (!resp.ok) {
    throw new Error(`Download failed (HTTP ${resp.status})`);
  }
  const buf = new Uint8Array(await resp.arrayBuffer());
  if (buf.length < 28) {
    throw new Error("Encrypted payload truncated");
  }
  const iv = buf.slice(0, 12);
  const ct = buf.slice(12);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);

  const outBlob = new Blob([plaintext], { type: "application/octet-stream" });
  const url = URL.createObjectURL(outBlob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = `${fileId}.decrypted`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const uploadBtn = document.getElementById("uploadBtn");
  if (uploadBtn) {
    uploadBtn.addEventListener("click", async () => {
      const f = document.getElementById("fileInput").files[0];
      const status = document.getElementById("status");
      const linkEl = document.getElementById("shareLink");
      if (!f) return;
      try {
        status.textContent = "Encrypting and uploading...";
        const url = await encryptAndUpload(f);
        status.textContent = "Upload complete.";
        linkEl.textContent = url;
      } catch (err) {
        status.textContent = err.message || "Upload failed";
      }
    });
  }

  const decryptBtn = document.getElementById("decryptBtn");
  if (decryptBtn) {
    decryptBtn.addEventListener("click", async () => {
      const status = document.getElementById("decryptStatus");
      try {
        status.textContent = "Fetching and decrypting...";
        await fetchAndDecrypt();
        status.textContent = "Decryption complete.";
      } catch (err) {
        status.textContent = err.message || "Decryption failed";
      }
    });
  }
});
