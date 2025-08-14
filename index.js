import 'dotenv/config';
import express from 'express';
import { google } from 'googleapis';
import Database from 'better-sqlite3';

const {
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  BASE_URL,
  PORT = 3003
} = process.env;

if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET || !BASE_URL) {
  console.error('Faltan envs: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, BASE_URL');
  process.exit(1);
}

const REDIRECT_URI = `${BASE_URL}/auth/google/callback`;

const oauth2Client = new google.auth.OAuth2(
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  REDIRECT_URI
);

const SCOPES = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.send'
];

const db = new Database('./data/tokens.db');
db.exec(`
CREATE TABLE IF NOT EXISTS tokens (
  connectionId TEXT PRIMARY KEY,
  refresh_token TEXT NOT NULL,
  access_token TEXT,
  expiry_date INTEGER
);
`);

const upsertStmt = db.prepare(`
INSERT INTO tokens (connectionId, refresh_token, access_token, expiry_date)
VALUES (@connectionId, @refresh_token, @access_token, @expiry_date)
ON CONFLICT(connectionId) DO UPDATE SET
  refresh_token=excluded.refresh_token,
  access_token=excluded.access_token,
  expiry_date=excluded.expiry_date
`);
const getStmt = db.prepare(`SELECT * FROM tokens WHERE connectionId = ?`);

const app = express();

app.get('/auth/google/:connectionId/start', (req, res) => {
  const { connectionId } = req.params;
  const url = oauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: SCOPES,
    state: connectionId
  });
  res.json({ connectionId, url });
});

app.get('/auth/google/callback', async (req, res) => {
  try {
    const { code, state } = req.query;
    const { tokens } = await oauth2Client.getToken(code);
    if (!tokens.refresh_token) {
      return res.status(400).send('No se recibió refresh_token. Revoca el acceso y vuelve a intentarlo.');
    }
    upsertStmt.run({
      connectionId: state,
      refresh_token: tokens.refresh_token,
      access_token: tokens.access_token || null,
      expiry_date: tokens.expiry_date || null
    });
    res.send('Autorización completada. Ya puedes cerrar esta ventana.');
  } catch (e) {
    console.error(e);
    res.status(500).send('Error en callback.');
  }
});

app.get('/token/:connectionId', async (req, res) => {
  try {
    const { connectionId } = req.params;
    const row = getStmt.get(connectionId);
    if (!row) return res.status(404).json({ error: 'connectionId no encontrado' });

    oauth2Client.setCredentials({
      refresh_token: row.refresh_token,
      access_token: row.access_token || undefined,
      expiry_date: row.expiry_date || undefined
    });

    const { credentials } = await oauth2Client.getAccessToken();

    upsertStmt.run({
      connectionId,
      refresh_token: row.refresh_token,
      access_token: credentials.access_token || null,
      expiry_date: credentials.expiry_date || null
    });

    res.json({
      access_token: credentials.access_token,
      expires_in: credentials.expiry_date
        ? Math.max(0, Math.floor((credentials.expiry_date - Date.now()) / 1000))
        : 3600
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Error al obtener token' });
  }
});

app.get('/health', (_, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  console.log(`Mini OAuth Broker escuchando en ${PORT}`);
});
