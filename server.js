require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const os = require('os');
const { DatabaseSync } = require('node:sqlite');
const { KMSClient, GenerateDataKeyCommand, DecryptCommand } = require('@aws-sdk/client-kms');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const PORT = process.env.PORT || 3000;
const AWS_REGION = process.env.AWS_REGION || 'ap-south-1';
const KMS_KEY_ID = process.env.KMS_KEY_ID || '';
const CAPABILITY_SECRET = process.env.CAPABILITY_SECRET || crypto.randomBytes(32).toString('hex');

const kmsClient = new KMSClient({ region: AWS_REGION });

// Initialize Built-in SQLite Database
const db = new DatabaseSync('./secure_vault.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email_cipher TEXT NOT NULL,
    secret_cipher TEXT NOT NULL,
    iv TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    encrypted_data_key TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    source_ip TEXT,
    status TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

// --- LAYER 1: SQL Injection Detection Engine ---
const SQLI_PATTERNS = [
  /(\bOR\b|\bAND\b)\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i,
  /(['";])\s*(--|#)/,
  /\b(UNION\s+SELECT|DROP\s+TABLE|DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b/i,
  /(\bEXEC\b|\bEXECUTE\b|\bxp_cmdshell\b)/i,
  /'\s*OR\s*'.*?'='.*?'/i
];

function detectSQLi(input) {
  if (typeof input !== 'string') return false;
  return SQLI_PATTERNS.some((pattern) => pattern.test(input));
}

function logSecurityEvent(eventType, payload, ip, status) {
  db.prepare(
    `INSERT INTO security_logs (event_type, payload, source_ip, status) VALUES (?, ?, ?, ?)`
  ).run(eventType, String(payload).slice(0, 200), ip || 'unknown', status);
}

// --- LAYER 2A: AWS KMS Envelope Encryption (AES-256-GCM) ---
async function encryptWithKMS(email, secretData) {
  if (!KMS_KEY_ID) throw new Error('KMS_KEY_ID is not configured.');

  const { Plaintext, CiphertextBlob } = await kmsClient.send(
    new GenerateDataKeyCommand({ KeyId: KMS_KEY_ID, KeySpec: 'AES_256' })
  );

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(Plaintext), iv);
  let encrypted = cipher.update(JSON.stringify({ email, secretData }), 'utf8', 'base64');
  encrypted += cipher.final('base64');

  return {
    emailCipher: crypto.createHash('sha256').update(email).digest('hex').slice(0, 16) + '...',
    secretCipher: encrypted,
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    encryptedDataKey: Buffer.from(CiphertextBlob).toString('base64')
  };
}

async function decryptWithKMS(record) {
  const { Plaintext } = await kmsClient.send(
    new DecryptCommand({ CiphertextBlob: Buffer.from(record.encrypted_data_key, 'base64') })
  );

  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(Plaintext),
    Buffer.from(record.iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(record.auth_tag, 'base64'));

  let decrypted = decipher.update(record.secret_cipher, 'base64', 'utf8');
  decrypted += decipher.final('utf8');
  return JSON.parse(decrypted);
}

// --- LAYER 2B: Capability Code Mechanism ---
function issueCapabilityCode(username, action = 'READ_SECRET') {
  const expiresAt = Date.now() + 5 * 60 * 1000;
  const data = `${username}:${action}:${expiresAt}`;
  const sig = crypto.createHmac('sha256', CAPABILITY_SECRET).update(data).digest('hex');
  return Buffer.from(`${data}:${sig}`).toString('base64url');
}

function verifyCapabilityCode(token, expectedUsername, expectedAction = 'READ_SECRET') {
  try {
    const decoded = Buffer.from(token, 'base64url').toString('utf8');
    const [username, action, expiresAt, sig] = decoded.split(':');
    if (!username || !action || !expiresAt || !sig) return false;
    if (Date.now() > Number(expiresAt)) return false;
    if (username !== expectedUsername || action !== expectedAction) return false;

    const expectedSig = crypto
      .createHmac('sha256', CAPABILITY_SECRET)
      .update(`${username}:${action}:${expiresAt}`)
      .digest('hex');

    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig));
  } catch {
    return false;
  }
}

// --- API ROUTES ---

app.get('/api/status', (req, res) => {
  res.json({
    host: os.hostname(),
    region: AWS_REGION,
    kmsConfigured: Boolean(KMS_KEY_ID),
    encryption: 'AWS KMS + AES-256-GCM'
  });
});

app.post('/api/users', async (req, res) => {
  const { username, email, secretData } = req.body;
  if (!username || !email || !secretData) {
    return res.status(400).json({ error: 'All fields are required.' });
  }

  if (detectSQLi(username) || detectSQLi(email) || detectSQLi(secretData)) {
    logSecurityEvent('SQLI_BLOCKED_REGISTER', username, req.ip, 'BLOCKED');
    return res.status(403).json({
      error: 'SQL Injection attempt detected and blocked by Layer 1 Defense.'
    });
  }

  try {
    const enc = await encryptWithKMS(email, secretData);
    db.prepare(
      `INSERT INTO users (username, email_cipher, secret_cipher, iv, auth_tag, encrypted_data_key)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(username, enc.emailCipher, enc.secretCipher, enc.iv, enc.authTag, enc.encryptedDataKey);

    const capabilityCode = issueCapabilityCode(username);
    logSecurityEvent('USER_ENCRYPTED_KMS', username, req.ip, 'SUCCESS');
    res.status(201).json({
      message: 'User data encrypted with AWS KMS (AES-256-GCM) and stored.',
      username,
      capabilityCode,
      storedCiphertextPreview: enc.secretCipher.slice(0, 36) + '...'
    });
  } catch (err) {
    console.error('Error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/secure-query', async (req, res) => {
  const { username, capabilityCode } = req.body;
  if (!username) return res.status(400).json({ error: 'Username is required.' });

  if (detectSQLi(username)) {
    logSecurityEvent('SQLI_ATTEMPT', username, req.ip, 'BLOCKED_LAYER_1');
    return res.status(403).json({
      blocked: true,
      layer: 'Layer 1 (SQLi Detection Engine)',
      error: 'SQL Injection payload detected and blocked! Event logged.'
    });
  }

  if (!capabilityCode || !verifyCapabilityCode(capabilityCode, username)) {
    logSecurityEvent('INVALID_CAPABILITY_CODE', username, req.ip, 'BLOCKED_LAYER_2');
    return res.status(401).json({
      blocked: true,
      layer: 'Layer 2 (Capability Code Verification)',
      error: 'Invalid or missing Capability Code. Access to AWS KMS decryption denied.'
    });
  }

  const row = db.prepare(`SELECT * FROM users WHERE username = ?`).get(username);
  if (!row) return res.status(404).json({ error: 'User not found.' });

  try {
    const decrypted = await decryptWithKMS(row);
    logSecurityEvent('AUTHORIZED_KMS_DECRYPT', username, req.ip, 'ALLOWED');
    res.json({ status: 'AUTHORIZED', username: row.username, decryptedData: decrypted });
  } catch (kmsErr) {
    res.status(500).json({ error: 'KMS Decryption failed: ' + kmsErr.message });
  }
});

app.post('/api/simulate-breach', (req, res) => {
  const { payload } = req.body;
  logSecurityEvent('BREACH_SIMULATION', payload || "' OR '1'='1", req.ip, 'DATA_PROTECTED_BY_AES256');

  const rows = db.prepare(
    `SELECT id, username, secret_cipher, iv, encrypted_data_key FROM users LIMIT 10`
  ).all();

  res.json({
    warning: 'Simulated Raw SQL Dump — Notice all sensitive data remains unreadable AES-256-GCM ciphertext locked by AWS KMS!',
    leakedRows: rows.map((r) => ({
      id: r.id,
      username: r.username,
      secret_cipher: r.secret_cipher,
      encrypted_data_key: r.encrypted_data_key.slice(0, 32) + '...'
    }))
  });
});

app.get('/api/logs', (req, res) => {
  const rows = db.prepare(`SELECT * FROM security_logs ORDER BY id DESC LIMIT 20`).all();
  res.json(rows);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`SQLi Leak Detection Server running on port ${PORT} (Host: ${os.hostname()})`);
});