/**
 * ╔══════════════════════════════════════════════════════════════════════╗
 * ║          VAULTLOCK — Advanced File Encryption System                ║
 * ║          AES-256-CBC | PBKDF2 Key Derivation | IV Randomization     ║
 * ╚══════════════════════════════════════════════════════════════════════╝
 *
 * INSTALLATION:
 *   npm init -y
 *   npm install express multer
 *
 * RUN:
 *   node app.js
 *   Open: http://localhost:3000
 */

"use strict";

// ─── Core Modules ────────────────────────────────────────────────────────────
const express  = require("express");
const multer   = require("multer");
const crypto   = require("crypto");     // Built-in Node.js crypto — no extra install
const fs       = require("fs");
const path     = require("path");
const os       = require("os");

// ─── App Initialization ───────────────────────────────────────────────────────
const app  = express();
const PORT = 3000;

// ─── Temporary File Storage (system temp dir) ─────────────────────────────────
// Multer stores uploads in OS temp folder; we delete them after processing
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, os.tmpdir()),
  filename:    (_req, file, cb) => {
    const safeName = `vaultlock_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    cb(null, safeName);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 }, // 500 MB max
});

// ─── Encryption Constants ─────────────────────────────────────────────────────
const ALGORITHM   = "aes-256-cbc";   // AES with 256-bit key in CBC mode
const IV_LENGTH   = 16;              // AES block size = 16 bytes
const SALT_LENGTH = 32;              // 256-bit salt for PBKDF2
const PBKDF2_ITER = 310_000;         // NIST-recommended minimum iterations (2023)
const KEY_LENGTH  = 32;             // 256 bits → 32 bytes for AES-256
const HMAC_LENGTH = 32;             // SHA-256 HMAC for integrity check

// File signature written to .enc files so we can verify authenticity
const VAULTLOCK_MAGIC = Buffer.from("VAULTLOCK01");

// ─── Key Derivation ───────────────────────────────────────────────────────────
/**
 * Derives a 256-bit AES key from a plaintext password using PBKDF2-HMAC-SHA256.
 * PBKDF2 is intentionally slow (via iterations) to resist brute-force attacks.
 *
 * @param {string} password - User-supplied password
 * @param {Buffer} salt     - Cryptographically random 32-byte salt
 * @returns {Buffer}        - 32-byte derived key
 */
function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITER, KEY_LENGTH, "sha256");
}

// ─── HMAC Integrity ───────────────────────────────────────────────────────────
/**
 * Computes an HMAC-SHA256 over the ciphertext to ensure integrity.
 * If the password is wrong or the file is tampered, HMAC verification fails.
 */
function computeHMAC(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

// ─── Encrypt File ─────────────────────────────────────────────────────────────
/**
 * Encrypts a file buffer with AES-256-CBC.
 *
 * Encrypted file layout (binary):
 * ┌─────────────────────────────────────────────────────┐
 * │ MAGIC (11 bytes)  — "VAULTLOCK01"                   │
 * │ SALT   (32 bytes) — random, for PBKDF2              │
 * │ IV     (16 bytes) — random, for AES-CBC             │
 * │ HMAC   (32 bytes) — HMAC-SHA256 of ciphertext       │
 * │ ORIGINAL FILENAME LENGTH (2 bytes, uint16 BE)       │
 * │ ORIGINAL FILENAME (variable, UTF-8)                 │
 * │ CIPHERTEXT (variable)                               │
 * └─────────────────────────────────────────────────────┘
 *
 * @param {Buffer} plainBuffer  - Raw file data
 * @param {string} password     - User-supplied password
 * @param {string} originalName - Original filename (stored inside .enc)
 * @returns {Buffer}            - Full encrypted blob
 */
function encryptBuffer(plainBuffer, password, originalName) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv   = crypto.randomBytes(IV_LENGTH);
  const key  = deriveKey(password, salt);

  // Encrypt the plaintext
  const cipher     = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted  = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);

  // Compute HMAC over the raw ciphertext for integrity verification
  const hmac = computeHMAC(key, encrypted);

  // Store original filename inside the .enc blob (needed for correct decrypted filename)
  const nameBuffer    = Buffer.from(originalName, "utf8");
  const nameLenBuffer = Buffer.alloc(2);
  nameLenBuffer.writeUInt16BE(nameBuffer.length, 0);

  // Assemble the final encrypted file structure
  return Buffer.concat([
    VAULTLOCK_MAGIC,
    salt,
    iv,
    hmac,
    nameLenBuffer,
    nameBuffer,
    encrypted,
  ]);
}

// ─── Decrypt File ─────────────────────────────────────────────────────────────
/**
 * Decrypts a VaultLock .enc file.
 * Verifies the magic header, derives the key, checks HMAC integrity,
 * then decrypts the ciphertext with AES-256-CBC.
 *
 * Throws descriptive errors on:
 *   - Invalid file format (wrong magic)
 *   - Wrong password (HMAC mismatch)
 *   - Corrupted / truncated file
 *
 * @param {Buffer} encBuffer - Full encrypted file data
 * @param {string} password  - User-supplied password
 * @returns {{ plainBuffer: Buffer, originalName: string }}
 */
function decryptBuffer(encBuffer, password) {
  let offset = 0;

  // ── 1. Verify magic header ────────────────────────────────────────────────
  const magic = encBuffer.slice(offset, offset + VAULTLOCK_MAGIC.length);
  offset += VAULTLOCK_MAGIC.length;

  if (!magic.equals(VAULTLOCK_MAGIC)) {
    throw new Error("Invalid file format: not a VaultLock encrypted file.");
  }

  // ── 2. Ensure file is long enough to contain all headers ─────────────────
  const minHeaderSize =
    VAULTLOCK_MAGIC.length + SALT_LENGTH + IV_LENGTH + HMAC_LENGTH + 2;
  if (encBuffer.length < minHeaderSize) {
    throw new Error("File is corrupted or truncated.");
  }

  // ── 3. Extract SALT, IV, HMAC ─────────────────────────────────────────────
  const salt = encBuffer.slice(offset, offset + SALT_LENGTH);
  offset += SALT_LENGTH;

  const iv = encBuffer.slice(offset, offset + IV_LENGTH);
  offset += IV_LENGTH;

  const storedHMAC = encBuffer.slice(offset, offset + HMAC_LENGTH);
  offset += HMAC_LENGTH;

  // ── 4. Derive key from password + salt ───────────────────────────────────
  const key = deriveKey(password, salt);

  // ── 5. Extract original filename ─────────────────────────────────────────
  const nameLen = encBuffer.readUInt16BE(offset);
  offset += 2;

  if (encBuffer.length < offset + nameLen) {
    throw new Error("File is corrupted: filename metadata missing.");
  }

  const originalName = encBuffer.slice(offset, offset + nameLen).toString("utf8");
  offset += nameLen;

  // ── 6. Extract ciphertext ─────────────────────────────────────────────────
  const ciphertext = encBuffer.slice(offset);

  if (ciphertext.length === 0) {
    throw new Error("File is corrupted: no ciphertext found.");
  }

  // ── 7. Verify HMAC (timing-safe comparison) ───────────────────────────────
  const computedHMAC = computeHMAC(key, ciphertext);
  if (!crypto.timingSafeEqual(storedHMAC, computedHMAC)) {
    throw new Error(
      "Wrong password or file has been tampered with. Decryption aborted."
    );
  }

  // ── 8. Decrypt ────────────────────────────────────────────────────────────
  try {
    const decipher   = crypto.createDecipheriv(ALGORITHM, key, iv);
    const plainBuffer = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return { plainBuffer, originalName };
  } catch {
    throw new Error(
      "Decryption failed: wrong password or corrupted data."
    );
  }
}

// ─── Helper: Safe temp file cleanup ──────────────────────────────────────────
function cleanupFile(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // Silently ignore cleanup errors
  }
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// ── Serve Frontend ────────────────────────────────────────────────────────────
app.get("/", (_req, res) => {
  res.setHeader("Content-Type", "text/html");
  res.send(HTML_PAGE);
});

// ── POST /encrypt ─────────────────────────────────────────────────────────────
app.post("/encrypt", upload.single("file"), (req, res) => {
  const uploadedPath = req.file?.path;

  try {
    // ── Input Validation ──────────────────────────────────────────────────
    if (!req.file) {
      return res.status(400).json({ error: "No file uploaded." });
    }
    const password = (req.body.password || "").trim();
    if (!password) {
      return res.status(400).json({ error: "Password is required." });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters." });
    }

    // ── Read file into memory ─────────────────────────────────────────────
    const plainBuffer  = fs.readFileSync(uploadedPath);
    const originalName = req.file.originalname;

    // ── Encrypt ───────────────────────────────────────────────────────────
    const encryptedBuffer = encryptBuffer(plainBuffer, password, originalName);

    // ── Send encrypted file as download ───────────────────────────────────
    const encFileName = `${path.basename(originalName, path.extname(originalName))}.enc`;
    res.setHeader("Content-Disposition", `attachment; filename="${encFileName}"`);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("X-Original-Name", encodeURIComponent(originalName));
    res.send(encryptedBuffer);

  } catch (err) {
    console.error("[Encrypt Error]", err.message);
    res.status(500).json({ error: `Encryption failed: ${err.message}` });
  } finally {
    cleanupFile(uploadedPath);
  }
});

// ── POST /decrypt ─────────────────────────────────────────────────────────────
app.post("/decrypt", upload.single("file"), (req, res) => {
  const uploadedPath = req.file?.path;

  try {
    // ── Input Validation ──────────────────────────────────────────────────
    if (!req.file) {
      return res.status(400).json({ error: "No file uploaded." });
    }
    const password = (req.body.password || "").trim();
    if (!password) {
      return res.status(400).json({ error: "Password is required." });
    }

    // ── Read encrypted file ───────────────────────────────────────────────
    const encBuffer = fs.readFileSync(uploadedPath);

    // ── Decrypt ───────────────────────────────────────────────────────────
    const { plainBuffer, originalName } = decryptBuffer(encBuffer, password);

    // ── Send decrypted file as download ───────────────────────────────────
    const safeOriginalName = path.basename(originalName).replace(/[^a-zA-Z0-9._\-\s]/g, "_");
    res.setHeader("Content-Disposition", `attachment; filename="${safeOriginalName}"`);
    res.setHeader("Content-Type", "application/octet-stream");
    res.send(plainBuffer);

  } catch (err) {
    console.error("[Decrypt Error]", err.message);
    const statusCode = err.message.includes("Wrong password") ? 401 : 400;
    res.status(statusCode).json({ error: err.message });
  } finally {
    cleanupFile(uploadedPath);
  }
});

// ─── Frontend HTML (Inline) ────────────────────────────────────────────────────
const HTML_PAGE = /* html */ `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>VaultLock — Advanced File Encryption</title>
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Barlow:wght@300;400;500;600;700&display=swap" rel="stylesheet"/>
<style>
/* ═══════════════════════════════════════════════
   RESET & ROOT VARIABLES
═══════════════════════════════════════════════ */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

:root {
  --bg-deep:     #080c10;
  --bg-panel:    #0d1117;
  --bg-card:     #111820;
  --bg-input:    #0a0f15;
  --border:      #1d2d3e;
  --border-glow: #1a6e9f;
  --accent:      #00d4ff;
  --accent-dim:  #007fa3;
  --accent2:     #00ff9d;
  --accent2-dim: #00915a;
  --warn:        #ff4e4e;
  --warn-dim:    #8a1f1f;
  --text-bright: #e8f4ff;
  --text-main:   #9ab4cc;
  --text-muted:  #3d5166;
  --font-mono:   'Share Tech Mono', monospace;
  --font-body:   'Barlow', sans-serif;
  --radius:      6px;
  --transition:  0.2s ease;
}

html { scroll-behavior: smooth; }

body {
  background: var(--bg-deep);
  color: var(--text-main);
  font-family: var(--font-body);
  font-weight: 400;
  min-height: 100vh;
  overflow-x: hidden;
}

/* ═══════════════════════════════════════════════
   BACKGROUND GRID EFFECT
═══════════════════════════════════════════════ */
body::before {
  content: '';
  position: fixed;
  inset: 0;
  background-image:
    linear-gradient(rgba(0,212,255,0.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,255,0.025) 1px, transparent 1px);
  background-size: 40px 40px;
  pointer-events: none;
  z-index: 0;
}

body::after {
  content: '';
  position: fixed;
  inset: 0;
  background: radial-gradient(ellipse 80% 60% at 50% 0%, rgba(0,100,150,0.12), transparent);
  pointer-events: none;
  z-index: 0;
}

/* ═══════════════════════════════════════════════
   LAYOUT WRAPPER
═══════════════════════════════════════════════ */
.wrapper {
  position: relative;
  z-index: 1;
  max-width: 1060px;
  margin: 0 auto;
  padding: 0 24px 80px;
}

/* ═══════════════════════════════════════════════
   HEADER
═══════════════════════════════════════════════ */
header {
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 60px 0 48px;
  text-align: center;
}

.logo-badge {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  background: linear-gradient(135deg, #0e1f2f 0%, #0d1923 100%);
  border: 1px solid var(--border-glow);
  border-radius: 40px;
  padding: 8px 20px;
  margin-bottom: 28px;
  box-shadow: 0 0 24px rgba(0,212,255,0.08);
}

.logo-badge .dot {
  width: 8px; height: 8px;
  border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 8px var(--accent);
  animation: pulse 2s infinite;
}

.logo-badge span {
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 3px;
  color: var(--accent);
  text-transform: uppercase;
}

@keyframes pulse {
  0%, 100% { opacity: 1; box-shadow: 0 0 8px var(--accent); }
  50%       { opacity: 0.5; box-shadow: 0 0 4px var(--accent); }
}

header h1 {
  font-size: clamp(2.4rem, 5vw, 3.8rem);
  font-weight: 700;
  color: var(--text-bright);
  letter-spacing: -1px;
  line-height: 1.1;
}

header h1 span {
  color: var(--accent);
  text-shadow: 0 0 30px rgba(0,212,255,0.4);
}

header p {
  margin-top: 14px;
  font-size: 0.95rem;
  color: var(--text-muted);
  letter-spacing: 0.5px;
  font-weight: 300;
  max-width: 480px;
}

/* ═══════════════════════════════════════════════
   INFO STRIP
═══════════════════════════════════════════════ */
.info-strip {
  display: flex;
  justify-content: center;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 48px;
}

.info-chip {
  display: flex;
  align-items: center;
  gap: 7px;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 7px 14px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: 0.5px;
}

.info-chip i {
  color: var(--accent);
  font-style: normal;
}

/* ═══════════════════════════════════════════════
   TWO-COLUMN GRID
═══════════════════════════════════════════════ */
.grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 24px;
}

@media (max-width: 700px) {
  .grid { grid-template-columns: 1fr; }
}

/* ═══════════════════════════════════════════════
   PANEL CARD
═══════════════════════════════════════════════ */
.panel {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  transition: border-color var(--transition), box-shadow var(--transition);
  position: relative;
}

.panel.encrypt-panel { --panel-accent: var(--accent);    --panel-accent-dim: var(--accent-dim); }
.panel.decrypt-panel { --panel-accent: var(--accent2);   --panel-accent-dim: var(--accent2-dim); }

.panel:hover {
  border-color: var(--panel-accent);
  box-shadow: 0 0 40px rgba(0,0,0,0.4), inset 0 0 0 1px rgba(255,255,255,0.02);
}

/* Accent line at top of panel */
.panel::before {
  content: '';
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent, var(--panel-accent), transparent);
  opacity: 0;
  transition: opacity var(--transition);
}

.panel:hover::before { opacity: 1; }

/* ─── Panel Header ─────────────────────────────── */
.panel-header {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 22px 26px;
  border-bottom: 1px solid var(--border);
  background: linear-gradient(90deg, rgba(255,255,255,0.012), transparent);
}

.panel-icon {
  width: 40px; height: 40px;
  border-radius: var(--radius);
  border: 1px solid var(--border);
  display: flex; align-items: center; justify-content: center;
  font-size: 18px;
  background: var(--bg-panel);
  flex-shrink: 0;
}

.panel-header h2 {
  font-size: 1.05rem;
  font-weight: 600;
  color: var(--text-bright);
  letter-spacing: 0.2px;
}

.panel-header p {
  font-size: 0.78rem;
  color: var(--text-muted);
  margin-top: 2px;
  font-weight: 300;
}

/* ─── Panel Body ───────────────────────────────── */
.panel-body { padding: 26px; }

/* ═══════════════════════════════════════════════
   FORM FIELDS
═══════════════════════════════════════════════ */
.field { margin-bottom: 18px; }

.field label {
  display: block;
  font-size: 0.72rem;
  font-family: var(--font-mono);
  color: var(--text-muted);
  letter-spacing: 2px;
  text-transform: uppercase;
  margin-bottom: 8px;
}

/* ── Drop Zone ─────────────────────────────────── */
.drop-zone {
  border: 1px dashed var(--border);
  border-radius: var(--radius);
  background: var(--bg-input);
  min-height: 110px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  position: relative;
  transition: border-color var(--transition), background var(--transition);
  text-align: center;
  padding: 20px;
  gap: 8px;
}

.drop-zone:hover,
.drop-zone.drag-over {
  border-color: var(--panel-accent);
  background: rgba(0,0,0,0.3);
}

.drop-zone input[type="file"] {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  opacity: 0;
  cursor: pointer;
}

.drop-zone .dz-icon { font-size: 26px; opacity: 0.3; }
.drop-zone .dz-text { font-size: 0.8rem; color: var(--text-muted); }
.drop-zone .dz-hint { font-size: 0.7rem; color: var(--text-muted); opacity: 0.5; }

.drop-zone.has-file .dz-icon { opacity: 1; font-size: 22px; }
.drop-zone.has-file .dz-text { color: var(--panel-accent); font-weight: 500; }

.file-name-display {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  color: var(--panel-accent);
  word-break: break-all;
  max-width: 200px;
}

/* ── Password Input ────────────────────────────── */
.password-wrap {
  position: relative;
}

.password-wrap input[type="password"],
.password-wrap input[type="text"] {
  width: 100%;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 44px 12px 14px;
  font-family: var(--font-mono);
  font-size: 0.85rem;
  color: var(--text-bright);
  outline: none;
  transition: border-color var(--transition), box-shadow var(--transition);
  letter-spacing: 1px;
}

.password-wrap input:focus {
  border-color: var(--panel-accent);
  box-shadow: 0 0 0 3px rgba(0,212,255,0.07);
}

.toggle-pw {
  position: absolute;
  right: 12px;
  top: 50%;
  transform: translateY(-50%);
  background: none;
  border: none;
  color: var(--text-muted);
  cursor: pointer;
  font-size: 14px;
  padding: 4px;
  transition: color var(--transition);
  user-select: none;
}

.toggle-pw:hover { color: var(--text-bright); }

/* ── Strength Bar ──────────────────────────────── */
.strength-wrap { margin-top: 6px; display: flex; align-items: center; gap: 8px; }

.strength-bars {
  display: flex; gap: 3px;
}

.strength-bar {
  width: 22px; height: 3px;
  border-radius: 2px;
  background: var(--border);
  transition: background var(--transition);
}

.strength-label {
  font-size: 0.68rem;
  font-family: var(--font-mono);
  color: var(--text-muted);
  letter-spacing: 1px;
}

/* ─── Strength levels ─── */
.strength-1 .strength-bar:nth-child(1) { background: #ff4e4e; }
.strength-2 .strength-bar:nth-child(-n+2) { background: #ff8f00; }
.strength-3 .strength-bar:nth-child(-n+3) { background: #f5c518; }
.strength-4 .strength-bar:nth-child(-n+4) { background: var(--accent2); }

/* ═══════════════════════════════════════════════
   BUTTONS
═══════════════════════════════════════════════ */
.btn {
  width: 100%;
  padding: 13px 20px;
  border: none;
  border-radius: var(--radius);
  font-family: var(--font-mono);
  font-size: 0.82rem;
  letter-spacing: 2px;
  text-transform: uppercase;
  cursor: pointer;
  position: relative;
  overflow: hidden;
  transition: all var(--transition);
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  margin-top: 6px;
}

.btn-encrypt {
  background: linear-gradient(135deg, #005e80, #003d55);
  color: var(--accent);
  border: 1px solid var(--accent-dim);
  box-shadow: 0 4px 20px rgba(0,100,150,0.2);
}

.btn-encrypt:hover:not(:disabled) {
  background: linear-gradient(135deg, #00799f, #004f6b);
  box-shadow: 0 6px 30px rgba(0,212,255,0.2);
  transform: translateY(-1px);
}

.btn-decrypt {
  background: linear-gradient(135deg, #005040, #003328);
  color: var(--accent2);
  border: 1px solid var(--accent2-dim);
  box-shadow: 0 4px 20px rgba(0,150,100,0.15);
}

.btn-decrypt:hover:not(:disabled) {
  background: linear-gradient(135deg, #006855, #004436);
  box-shadow: 0 6px 30px rgba(0,255,157,0.15);
  transform: translateY(-1px);
}

.btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
  transform: none;
}

/* Ripple effect */
.btn::after {
  content: '';
  position: absolute;
  border-radius: 50%;
  width: 5px; height: 5px;
  background: rgba(255,255,255,0.15);
  transform: scale(0);
  opacity: 0;
  transition: transform 0.5s, opacity 0.5s;
}

.btn:active::after {
  transform: scale(80);
  opacity: 1;
  transition: 0s;
}

/* ── Spinner ──────────────────────────────────── */
.spinner {
  width: 14px; height: 14px;
  border: 2px solid rgba(255,255,255,0.2);
  border-top-color: currentColor;
  border-radius: 50%;
  animation: spin 0.7s linear infinite;
  display: none;
}

.loading .spinner { display: block; }
.loading .btn-text { display: none; }

@keyframes spin { to { transform: rotate(360deg); } }

/* ═══════════════════════════════════════════════
   STATUS MESSAGES
═══════════════════════════════════════════════ */
.status-box {
  margin-top: 16px;
  border-radius: var(--radius);
  padding: 12px 16px;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  letter-spacing: 0.5px;
  line-height: 1.5;
  display: none;
  animation: fadeSlide 0.25s ease;
  word-break: break-word;
}

.status-box.show { display: block; }

.status-box.success {
  background: rgba(0,255,157,0.05);
  border: 1px solid var(--accent2-dim);
  color: var(--accent2);
}

.status-box.error {
  background: rgba(255,78,78,0.06);
  border: 1px solid var(--warn-dim);
  color: var(--warn);
}

.status-box.info {
  background: rgba(0,212,255,0.05);
  border: 1px solid var(--accent-dim);
  color: var(--accent);
}

@keyframes fadeSlide {
  from { opacity: 0; transform: translateY(-6px); }
  to   { opacity: 1; transform: translateY(0); }
}

/* ═══════════════════════════════════════════════
   PROGRESS BAR
═══════════════════════════════════════════════ */
.progress-wrap {
  height: 2px;
  background: var(--border);
  border-radius: 2px;
  margin-top: 12px;
  overflow: hidden;
  opacity: 0;
  transition: opacity var(--transition);
}

.progress-wrap.active { opacity: 1; }

.progress-fill {
  height: 100%;
  width: 0%;
  border-radius: 2px;
  transition: width 0.4s ease;
}

.encrypt-panel .progress-fill { background: var(--accent); }
.decrypt-panel .progress-fill { background: var(--accent2); }

/* ═══════════════════════════════════════════════
   FOOTER
═══════════════════════════════════════════════ */
footer {
  text-align: center;
  padding: 40px 0 0;
  font-family: var(--font-mono);
  font-size: 0.7rem;
  color: var(--text-muted);
  letter-spacing: 1px;
}

footer span { color: var(--accent); }
</style>
</head>
<body>

<div class="wrapper">

  <!-- ── HEADER ── -->
  <header>
    <div class="logo-badge">
      <div class="dot"></div>
      <span>SECURE // AES-256-CBC // PBKDF2</span>
    </div>
    <h1>Vault<span>Lock</span></h1>
    <p>Military-grade file encryption. Zero server storage. Files deleted after processing.</p>
  </header>

  <!-- ── INFO CHIPS ── -->
  <div class="info-strip">
    <div class="info-chip"><i>⚡</i> AES-256-CBC</div>
    <div class="info-chip"><i>⚡</i> PBKDF2-SHA256 · 310K iter</div>
    <div class="info-chip"><i>⚡</i> Random IV + Salt</div>
    <div class="info-chip"><i>⚡</i> HMAC-SHA256 Integrity</div>
    <div class="info-chip"><i>⚡</i> Files deleted post-process</div>
  </div>

  <!-- ── PANEL GRID ── -->
  <div class="grid">

    <!-- ════ ENCRYPT PANEL ════ -->
    <div class="panel encrypt-panel">
      <div class="panel-header">
        <div class="panel-icon">🔒</div>
        <div>
          <h2>Encrypt File</h2>
          <p>Converts any file into an encrypted .enc archive</p>
        </div>
      </div>
      <div class="panel-body">
        <form id="encryptForm" enctype="multipart/form-data">

          <div class="field">
            <label>// Select File</label>
            <div class="drop-zone" id="encDZ">
              <input type="file" name="file" id="encFile" required/>
              <div class="dz-icon" id="encIcon">📂</div>
              <div class="dz-text" id="encText">Drop file here or click to browse</div>
              <div class="dz-hint">PDF, Images, Video, ZIP — any format up to 500MB</div>
              <div class="file-name-display" id="encFileName"></div>
            </div>
          </div>

          <div class="field">
            <label>// Encryption Password</label>
            <div class="password-wrap">
              <input type="password" name="password" id="encPass" placeholder="Enter strong password…" autocomplete="new-password" required/>
              <button type="button" class="toggle-pw" onclick="togglePw('encPass', this)">👁</button>
            </div>
            <div class="strength-wrap">
              <div class="strength-bars" id="encStrBars">
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
              </div>
              <span class="strength-label" id="encStrLabel">—</span>
            </div>
          </div>

          <div class="progress-wrap" id="encProgress">
            <div class="progress-fill" id="encProgressFill"></div>
          </div>

          <button type="submit" class="btn btn-encrypt" id="encBtn">
            <span class="spinner"></span>
            <span class="btn-text">🔒 &nbsp;ENCRYPT &amp; DOWNLOAD</span>
          </button>

          <div class="status-box" id="encStatus"></div>
        </form>
      </div>
    </div>

    <!-- ════ DECRYPT PANEL ════ -->
    <div class="panel decrypt-panel">
      <div class="panel-header">
        <div class="panel-icon">🔓</div>
        <div>
          <h2>Decrypt File</h2>
          <p>Recovers the original file from a .enc archive</p>
        </div>
      </div>
      <div class="panel-body">
        <form id="decryptForm" enctype="multipart/form-data">

          <div class="field">
            <label>// Select .enc File</label>
            <div class="drop-zone" id="decDZ">
              <input type="file" name="file" id="decFile" accept=".enc" required/>
              <div class="dz-icon" id="decIcon">📦</div>
              <div class="dz-text" id="decText">Drop .enc file or click to browse</div>
              <div class="dz-hint">Only VaultLock .enc files are accepted</div>
              <div class="file-name-display" id="decFileName"></div>
            </div>
          </div>

          <div class="field">
            <label>// Decryption Password</label>
            <div class="password-wrap">
              <input type="password" name="password" id="decPass" placeholder="Enter your password…" autocomplete="current-password" required/>
              <button type="button" class="toggle-pw" onclick="togglePw('decPass', this)">👁</button>
            </div>
            <div class="strength-wrap">
              <div class="strength-bars" id="decStrBars">
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
                <div class="strength-bar"></div>
              </div>
              <span class="strength-label" id="decStrLabel">—</span>
            </div>
          </div>

          <div class="progress-wrap" id="decProgress">
            <div class="progress-fill" id="decProgressFill"></div>
          </div>

          <button type="submit" class="btn btn-decrypt" id="decBtn">
            <span class="spinner"></span>
            <span class="btn-text">🔓 &nbsp;DECRYPT &amp; DOWNLOAD</span>
          </button>

          <div class="status-box" id="decStatus"></div>
        </form>
      </div>
    </div>

  </div><!-- /grid -->

  <footer>
    VaultLock &nbsp;·&nbsp; AES-256-CBC &nbsp;·&nbsp; <span>All processing is local</span>
    &nbsp;·&nbsp; Files are deleted immediately after transfer
  </footer>

</div><!-- /wrapper -->

<script>
/* ════════════════════════════════════════════════════
   DROP-ZONE FEEDBACK
════════════════════════════════════════════════════ */
function initDropZone(dzId, inputId, iconId, textId, fileNameId) {
  const dz    = document.getElementById(dzId);
  const input = document.getElementById(inputId);

  // Show filename when user picks a file
  input.addEventListener("change", () => {
    const file = input.files[0];
    if (file) {
      dz.classList.add("has-file");
      document.getElementById(iconId).textContent     = "✅";
      document.getElementById(textId).textContent     = "File selected";
      document.getElementById(fileNameId).textContent = file.name;
    }
  });

  // Drag-and-drop visual feedback
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag-over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag-over");
    if (e.dataTransfer.files.length) {
      const dt = e.dataTransfer;
      // Transfer files to the hidden input
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(dt.files[0]);
      input.files = dataTransfer.files;
      input.dispatchEvent(new Event("change"));
    }
  });
}

initDropZone("encDZ", "encFile", "encIcon", "encText", "encFileName");
initDropZone("decDZ", "decFile", "decIcon", "decText", "decFileName");

/* ════════════════════════════════════════════════════
   PASSWORD VISIBILITY TOGGLE
════════════════════════════════════════════════════ */
function togglePw(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (inp.type === "password") {
    inp.type = "text";
    btn.textContent = "🙈";
  } else {
    inp.type = "password";
    btn.textContent = "👁";
  }
}

/* ════════════════════════════════════════════════════
   PASSWORD STRENGTH METER
════════════════════════════════════════════════════ */
function measureStrength(pw) {
  let score = 0;
  if (pw.length >= 8)  score++;
  if (pw.length >= 14) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (score > 4) score = 4;
  return score;
}

function updateStrength(inputId, barWrapId, labelId) {
  const pw    = document.getElementById(inputId).value;
  const wrap  = document.getElementById(barWrapId);
  const label = document.getElementById(labelId);
  const levels = ["—", "WEAK", "FAIR", "GOOD", "STRONG"];
  if (!pw) {
    wrap.className = "strength-bars";
    label.textContent = "—";
    return;
  }
  const score = measureStrength(pw);
  wrap.className = "strength-bars strength-" + score;
  label.textContent = levels[score] || "—";
}

document.getElementById("encPass").addEventListener("input", () => updateStrength("encPass", "encStrBars", "encStrLabel"));
document.getElementById("decPass").addEventListener("input", () => updateStrength("decPass", "decStrBars", "decStrLabel"));

/* ════════════════════════════════════════════════════
   STATUS MESSAGE HELPER
════════════════════════════════════════════════════ */
function showStatus(elId, message, type) {
  const el = document.getElementById(elId);
  el.textContent = message;
  el.className = "status-box show " + type;
}

function hideStatus(elId) {
  document.getElementById(elId).className = "status-box";
}

/* ════════════════════════════════════════════════════
   PROGRESS BAR ANIMATION
════════════════════════════════════════════════════ */
function startProgress(progressId, fillId) {
  const wrap = document.getElementById(progressId);
  const fill = document.getElementById(fillId);
  wrap.classList.add("active");
  fill.style.width = "0%";
  // Fake incremental progress for UX
  let pct = 0;
  return setInterval(() => {
    pct += Math.random() * 18;
    if (pct > 85) pct = 85; // Hold at 85% until real response
    fill.style.width = pct + "%";
  }, 200);
}

function finishProgress(progressId, fillId, interval) {
  clearInterval(interval);
  document.getElementById(fillId).style.width = "100%";
  setTimeout(() => {
    document.getElementById(progressId).classList.remove("active");
    document.getElementById(fillId).style.width = "0%";
  }, 600);
}

/* ════════════════════════════════════════════════════
   TRIGGER FILE DOWNLOAD FROM BLOB
════════════════════════════════════════════════════ */
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a   = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 3000);
}

/* ════════════════════════════════════════════════════
   ENCRYPT FORM SUBMIT
════════════════════════════════════════════════════ */
document.getElementById("encryptForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideStatus("encStatus");

  const btn      = document.getElementById("encBtn");
  const file     = document.getElementById("encFile").files[0];
  const password = document.getElementById("encPass").value.trim();

  // ── Client-side validation ─────────────────────────────────────────────
  if (!file) {
    return showStatus("encStatus", "⚠ Please select a file to encrypt.", "error");
  }
  if (!password) {
    return showStatus("encStatus", "⚠ Password cannot be empty.", "error");
  }
  if (password.length < 6) {
    return showStatus("encStatus", "⚠ Password must be at least 6 characters.", "error");
  }

  // ── UI: loading state ──────────────────────────────────────────────────
  btn.disabled = true;
  btn.classList.add("loading");
  const interval = startProgress("encProgress", "encProgressFill");
  showStatus("encStatus", "⏳ Encrypting with AES-256-CBC… please wait.", "info");

  try {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("password", password);

    const response = await fetch("/encrypt", { method: "POST", body: formData });
    finishProgress("encProgress", "encProgressFill", interval);

    if (!response.ok) {
      const err = await response.json();
      return showStatus("encStatus", "✖ " + err.error, "error");
    }

    // ── Download the encrypted file ────────────────────────────────────
    const blob     = await response.blob();
    const baseName = file.name.replace(/\\.[^.]+$/, "");
    downloadBlob(blob, baseName + ".enc");

    showStatus("encStatus",
      "✔ File encrypted successfully!\\n" +
      "📦 Saved as: " + baseName + ".enc\\n" +
      "🔑 Keep your password safe — it cannot be recovered.",
      "success"
    );

    // Reset form
    document.getElementById("encryptForm").reset();
    const dz = document.getElementById("encDZ");
    dz.classList.remove("has-file");
    document.getElementById("encIcon").textContent     = "📂";
    document.getElementById("encText").textContent     = "Drop file here or click to browse";
    document.getElementById("encFileName").textContent = "";
    document.getElementById("encStrBars").className    = "strength-bars";
    document.getElementById("encStrLabel").textContent = "—";

  } catch (err) {
    finishProgress("encProgress", "encProgressFill", interval);
    showStatus("encStatus", "✖ Network error: " + err.message, "error");
  } finally {
    btn.disabled = false;
    btn.classList.remove("loading");
  }
});

/* ════════════════════════════════════════════════════
   DECRYPT FORM SUBMIT
════════════════════════════════════════════════════ */
document.getElementById("decryptForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideStatus("decStatus");

  const btn      = document.getElementById("decBtn");
  const file     = document.getElementById("decFile").files[0];
  const password = document.getElementById("decPass").value.trim();

  // ── Client-side validation ─────────────────────────────────────────────
  if (!file) {
    return showStatus("decStatus", "⚠ Please select a .enc file to decrypt.", "error");
  }
  if (!file.name.endsWith(".enc")) {
    return showStatus("decStatus", "⚠ File must be a VaultLock .enc file.", "error");
  }
  if (!password) {
    return showStatus("decStatus", "⚠ Password cannot be empty.", "error");
  }

  // ── UI: loading state ──────────────────────────────────────────────────
  btn.disabled = true;
  btn.classList.add("loading");
  const interval = startProgress("decProgress", "decProgressFill");
  showStatus("decStatus", "⏳ Verifying HMAC and decrypting… please wait.", "info");

  try {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("password", password);

    const response = await fetch("/decrypt", { method: "POST", body: formData });
    finishProgress("decProgress", "decProgressFill", interval);

    if (!response.ok) {
      const err = await response.json();
      // 401 = wrong password; 400 = bad format / corrupted
      const prefix = response.status === 401 ? "🔑 " : "⚠ ";
      return showStatus("decStatus", prefix + err.error, "error");
    }

    // ── Determine filename from Content-Disposition header ─────────────
    const disposition = response.headers.get("Content-Disposition") || "";
    const match       = disposition.match(/filename="(.+?)"/);
    const fileName    = match ? match[1] : "decrypted_file";

    const blob = await response.blob();
    downloadBlob(blob, fileName);

    showStatus("decStatus",
      "✔ File decrypted successfully!\\n" +
      "📄 Restored as: " + fileName,
      "success"
    );

    // Reset form
    document.getElementById("decryptForm").reset();
    const dz = document.getElementById("decDZ");
    dz.classList.remove("has-file");
    document.getElementById("decIcon").textContent     = "📦";
    document.getElementById("decText").textContent     = "Drop .enc file or click to browse";
    document.getElementById("decFileName").textContent = "";
    document.getElementById("decStrBars").className    = "strength-bars";
    document.getElementById("decStrLabel").textContent = "—";

  } catch (err) {
    finishProgress("decProgress", "decProgressFill", interval);
    showStatus("decStatus", "✖ Network error: " + err.message, "error");
  } finally {
    btn.disabled = false;
    btn.classList.remove("loading");
  }
});
</script>
</body>
</html>`;

// ─── Start Server ─────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log("╔══════════════════════════════════════════════════════╗");
  console.log("║         VaultLock — File Encryption System           ║");
  console.log("╠══════════════════════════════════════════════════════╣");
  console.log(`║  Server running at: http://localhost:${PORT}            ║`);
  console.log("║  Algorithm : AES-256-CBC                             ║");
  console.log("║  Key Derive: PBKDF2-SHA256 (310,000 iterations)      ║");
  console.log("║  Integrity : HMAC-SHA256                             ║");
  console.log("║  Max Upload: 500 MB                                  ║");
  console.log("╚══════════════════════════════════════════════════════╝");
});
