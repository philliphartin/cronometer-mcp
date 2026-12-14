// Single-account Laravel Cloud adapter for auth-server.js. Keep the local SQLite setup separate.
'use strict';

const express = require('express');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { setTimeout: sleep } = require('node:timers/promises');
const ISSUER = new URL(process.env.MCP_ISSUER || process.env.APP_URL).origin;
if (!ISSUER.startsWith('https://')) throw new Error('APP_URL must be HTTPS');
const RESOURCE = ISSUER + '/mcp';
const CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';
const UPSTREAM = 'http://127.0.0.1:8430';
const ownerKey = process.env.MCP_BEARER_TOKEN;
if (!/^[!-~]{32,}$/.test(ownerKey || '')) throw new Error('Set MCP_BEARER_TOKEN');
const internalKey = crypto.randomBytes(32).toString('hex');

const ACCESS_TOKEN_TTL_S = 3600;
const REFRESH_TOKEN_TTL_S = 30 * 24 * 3600;
const AUTH_CODE_TTL_S = 60;

const now = () => Math.floor(Date.now() / 1000);

// Tokens are stored hashed: a leaked database should not hand over live
// credentials the way a plaintext table would.
const hashToken = (t) => crypto.createHash('sha256').update(t).digest('hex');
const newSecret = () => crypto.randomBytes(32).toString('base64url');

function timingSafeEqualStr(a, b) {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}


const schema = `
  CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY, client_secret_hash TEXT, redirect_uri TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS oauth_grants (
    digest TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL,
    audience TEXT NOT NULL, scope TEXT NOT NULL, challenge TEXT, expires_at BIGINT NOT NULL
  );
`;
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function loginPage({ params, error }) {
  const hidden = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join('\n      ');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cronometer MCP</title>



<style>
  :root{color-scheme:light dark;--fg:#111;--muted:#666;--line:#d8d8d8;--bg:#fff}
  @media (prefers-color-scheme:dark){
    :root{--fg:#eee;--muted:#999;--line:#333;--bg:#0e0e0e}
  }
  *{box-sizing:border-box}
  body{font:15px/1.5 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);
       display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:1.5rem}
  form{width:100%;max-width:20rem}
  img{display:block;width:40px;height:40px;margin-bottom:1.25rem}
  h1{font-size:1rem;font-weight:600;margin:0 0 .25rem}
  p{color:var(--muted);margin:0 0 1.5rem}
  label{display:block;font-size:.8125rem;color:var(--muted);margin-bottom:.375rem}
  input{width:100%;padding:.5rem .625rem;border:1px solid var(--line);border-radius:3px;
        background:transparent;color:inherit;font:inherit}
  input:focus{outline:2px solid var(--fg);outline-offset:-1px;border-color:transparent}
  button{width:100%;margin-top:1rem;padding:.5rem;border:1px solid var(--fg);border-radius:3px;
         background:var(--fg);color:var(--bg);font:inherit;cursor:pointer}
  button:hover{opacity:.85}
  .err{color:#c0392b;margin:0 0 1rem}
  @media (prefers-color-scheme:dark){.err{color:#ff7a6b}}
</style></head><body>
  <form method="POST" action="/authorize">
      ${hidden}

      <h1>Cronometer</h1>
      <p>Allow ChatGPT to read and change your Cronometer diary. Enter the MCP bearer token you configured in Laravel Cloud.</p>
      ${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
      <label for="password">Connector key</label>
      <input id="password" type="password" name="password" autofocus autocomplete="current-password" required>
      <button type="submit">Allow ChatGPT</button>
  </form>
</body></html>`;
}


function cors(req, res, next) {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type, MCP-Protocol-Version');
  res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
}

// --- discovery -------------------------------------------------------------

const resourceMetadata = {
  resource: RESOURCE,
  authorization_servers: [ISSUER],
  bearer_methods_supported: ['header'],
  scopes_supported: ['cronometer'],
  // RFC 9728 section 2. A client with somewhere to show a name gets one.
  resource_name: 'Cronometer',
  resource_documentation: ISSUER,
};


const asMetadata = {
  issuer: ISSUER,
  authorization_response_iss_parameter_supported: true,
  authorization_endpoint: `${ISSUER}/authorize`,
  token_endpoint: `${ISSUER}/token`,
  registration_endpoint: `${ISSUER}/register`,
  scopes_supported: ['cronometer', 'offline_access'],
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code', 'refresh_token'],
  code_challenge_methods_supported: ['S256'],
  token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
  service_documentation: ISSUER,
};


function limit(max) {
  let count = 0, resetAt = 0;
  return (_req, res, next) => {
    if (now() >= resetAt) { count = 0; resetAt = now() + 60; }
    if (++count > max) return res.sendStatus(429);
    next();
  };
}

function createApp(db, upstream = UPSTREAM) {
  const app = express();
  const query = (sql, ...args) => db.query(sql, args);
  const first = async (...args) => (await query(...args)).rows[0];
  const getClient = id => typeof id === 'string' &&
    first('SELECT * FROM oauth_clients WHERE client_id = $1', id);
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    });
    next();
  });
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));
  app.use(express.json({ limit: '256kb' }));
  app.get(['/', '/health'], (_req, res) => res.type('text').send('ok'));
  app.use(['/.well-known', '/register', '/token'], cors);
  app.get(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'],
    (_req, res) => res.json(resourceMetadata));
  app.get(['/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/mcp'],
    (_req, res) => res.json(asMetadata));

  app.post('/register', limit(10), async (req, res) => {
    const { redirect_uris, token_endpoint_auth_method: method = 'client_secret_basic' } = req.body || {};
    if (!Array.isArray(redirect_uris) || redirect_uris.length !== 1 || redirect_uris[0] !== CALLBACK)
      return res.status(400).json({error: 'invalid_redirect_uri'});
    if (!asMetadata.token_endpoint_auth_methods_supported.includes(method))
      return res.status(400).json({error: 'invalid_client_metadata'});
    const id = crypto.randomUUID();
    const secret = method === 'none' ? null : newSecret();
    await query('INSERT INTO oauth_clients (client_id, client_secret_hash, redirect_uri) VALUES ($1,$2,$3)',
      id, secret && hashToken(secret), CALLBACK);
    res.status(201).json({
      client_id: id, client_id_issued_at: now(), redirect_uris, token_endpoint_auth_method: method,
      grant_types: asMetadata.grant_types_supported, response_types: ['code'],
      ...(secret && {client_secret: secret, client_secret_expires_at: 0}),
    });
  });

  async function authorize(req, res) {
    const post = req.method === 'POST';
    const p = (post ? req.body : req.query) || {};
    const {response_type, client_id, redirect_uri, code_challenge, code_challenge_method,
      resource = RESOURCE, state, scope = 'cronometer'} = p;
    const params = {response_type, client_id, redirect_uri, code_challenge,
      code_challenge_method, resource, state, scope};
    if (Object.values(params).some(v => v !== undefined && typeof v !== 'string') ||
        response_type !== 'code' || resource !== RESOURCE || redirect_uri !== CALLBACK ||
        code_challenge_method !== 'S256' || !/^[\w-]{43}$/.test(code_challenge) ||
        !scope.split(' ').includes('cronometer') ||
        !scope.split(' ').every(s => asMetadata.scopes_supported.includes(s)) ||
        (await getClient(client_id))?.redirect_uri !== redirect_uri)
      return res.status(400).send('Invalid authorization request');
    if (!post) return res.send(loginPage({params}));
    if (req.get('origin') && req.get('origin') !== ISSUER) return res.sendStatus(403);
    if (typeof p.password !== 'string' || !timingSafeEqualStr(hashToken(p.password), hashToken(ownerKey)))
      return res.status(401).send(loginPage({params, error: 'Incorrect connector key.'}));
    const code = newSecret();
    await query(`INSERT INTO oauth_grants (digest,kind,client_id,audience,scope,challenge,expires_at)
      VALUES ($1,'code',$2,$3,$4,$5,$6)`, hashToken(code), client_id, resource, scope,
      code_challenge, now() + AUTH_CODE_TTL_S);
    const url = new URL(redirect_uri);
    url.searchParams.set('code', code);
    url.searchParams.set('iss', ISSUER);
    if (state) url.searchParams.set('state', state);
    res.redirect(303, url.toString());
  }
  app.get('/authorize', authorize);
  app.post('/authorize', limit(10), authorize);

  async function authenticateClient(req) {
    const body = req.body || {};
    let clientId = body.client_id;
    let clientSecret = body.client_secret;
  
    const auth = req.get('authorization');
    if (auth && auth.startsWith('Basic ')) {
      const decoded = Buffer.from(auth.slice(6), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx !== -1) {
        clientId = decodeURIComponent(decoded.slice(0, idx));
        clientSecret = decodeURIComponent(decoded.slice(idx + 1));
      }
    }
  
    if (!clientId) return { error: 'invalid_client' };
    const client = await getClient(clientId);
    if (!client) return { error: 'invalid_client' };
  
    if (client.client_secret_hash) {
      if (typeof clientSecret !== "string") return { error: 'invalid_client' };
      if (!timingSafeEqualStr(hashToken(clientSecret), client.client_secret_hash)) {
        return { error: 'invalid_client' };
      }
    }
    return { client };
  }

  app.post('/token', limit(60), async (req, res) => {
    const b = req.body || {};
    const {client} = await authenticateClient(req);
    if (!client) return res.status(401).json({error: 'invalid_client'});
    if (b.resource !== undefined && b.resource !== RESOURCE)
      return res.status(400).json({error: 'invalid_target'});
    const code = b.grant_type === 'authorization_code';
    if (!code && b.grant_type !== 'refresh_token')
      return res.status(400).json({error: 'unsupported_grant_type'});
    const value = code ? b.code : b.refresh_token;
    if (typeof value !== 'string' || (code && (b.redirect_uri !== client.redirect_uri ||
        typeof b.code_verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(b.code_verifier))))
      return res.status(400).json({error: 'invalid_request'});
    const challenge = code ? crypto.createHash('sha256').update(b.code_verifier).digest('base64url') : null;
    // Atomically consume a code or refresh token and mint its replacements.
    const conn = await db.connect();
    try {
      await conn.query('BEGIN');
      const {rows: [grant]} = await conn.query(`DELETE FROM oauth_grants
        WHERE digest=$1 AND kind=$2 AND client_id=$3 AND audience=$4 AND expires_at>$5 RETURNING *`,
        [hashToken(value), code ? 'code' : 'refresh', client.client_id, RESOURCE, now()]);
      if (!grant || grant.challenge !== challenge || (b.scope && b.scope !== grant.scope)) {
        await conn.query('ROLLBACK');
        return res.status(400).json({error: 'invalid_grant'});
      }
      const access = newSecret(), refresh = newSecret();
      await conn.query(`INSERT INTO oauth_grants (digest,kind,client_id,audience,scope,expires_at)
        VALUES ($1,'access',$2,$3,$4,$5), ($6,'refresh',$2,$3,$4,$7)`,
        [hashToken(access), client.client_id, RESOURCE, grant.scope, now()+ACCESS_TOKEN_TTL_S,
          hashToken(refresh), now()+REFRESH_TOKEN_TTL_S]);
      await conn.query('DELETE FROM oauth_grants WHERE expires_at <= $1', [now()]);
      await conn.query('COMMIT');
      res.json({access_token: access, refresh_token: refresh, token_type: 'Bearer',
        scope: grant.scope, expires_in: ACCESS_TOKEN_TTL_S});
    } catch (error) {
      await conn.query('ROLLBACK');
      throw error;
    } finally { conn.release(); }
  });

  app.all('/mcp', async (req, res) => {
    if (req.get('origin') && req.get('origin') !== ISSUER) return res.sendStatus(403);
    const token = /^Bearer (\S+)$/i.exec(req.get('authorization') || '')?.[1];
    const authorized = token && (timingSafeEqualStr(hashToken(token), hashToken(ownerKey)) ||
      (await first(`SELECT scope FROM oauth_grants WHERE digest=$1 AND kind='access'
        AND audience=$2 AND expires_at>$3`, hashToken(token), RESOURCE, now()))?.scope.split(' ').includes('cronometer'));
    if (!authorized) {
      res.set('WWW-Authenticate', 'Bearer resource_metadata="' + ISSUER +
        '/.well-known/oauth-protected-resource/mcp", scope="cronometer"');
      return res.sendStatus(401);
    }
    if (req.method !== 'POST') return res.set('Allow', 'POST').sendStatus(405);
    const headers = {Authorization: 'Bearer ' + internalKey, Accept: 'application/json, text/event-stream',
      'Content-Type': 'application/json'};
    if (req.get('mcp-protocol-version')) headers['mcp-protocol-version'] = req.get('mcp-protocol-version');
    const result = await fetch(upstream + '/mcp', {method: 'POST', headers, body: JSON.stringify(req.body),
      signal: AbortSignal.timeout(120000), redirect: 'error'});
    res.status(result.status).type(result.headers.get('content-type') || 'application/json').send(await result.text());
  });
  app.use((error, _req, res, _next) => {
    const status = error.status === 413 ? 413 : error.status === 400 || error instanceof URIError ? 400 : 503;
    if (status === 503) console.error('OAuth request failed', error.code || error.name);
    res.sendStatus(status);
  });
  return app;
}

async function start() {
  const { Pool } = require('pg');
  const url = new URL(process.env.DATABASE_URL);
  // Cloud's Sydney alias points to Neon. Preserve the endpoint ID and use the
  // regional hostname covered by the Postgres certificate for SNI and TLS.
  const alias = /^([a-z0-9-]+)\.aws-ap-southeast-2\.pg\.laravel\.cloud$/.exec(url.hostname);
  if (alias) url.hostname = alias[1] + '.ap-southeast-2.aws.neon.tech';
  url.searchParams.set('sslmode', 'verify-full');
  // Release idle connections so Serverless Postgres can sleep. No scheduled queries.
  const pool = new Pool({connectionString: url.href, max: 2, idleTimeoutMillis: 5000,
    connectionTimeoutMillis: 15000});
  pool.on('error', err => console.error('Postgres connection closed', err.code));
  await pool.query(schema);
  console.log('OAuth storage ready');
  const env = {...process.env, APP_URL: UPSTREAM, MCP_BEARER_TOKEN: internalKey};
  delete env.DATABASE_URL;
  const child = spawn('python', ['-m','uvicorn','main:create_app','--factory','--host','127.0.0.1',
    '--port','8430','--workers','1','--no-access-log','--ws','none'], {env, stdio:'inherit'});
  let server, stopping = false;
  child.on('exit', () => process.exit(stopping ? 0 : 1));
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => {
    stopping = true;
    server?.close();
    child.kill('SIGTERM');
    pool.end();
  });
  for (let i = 0; i < 120; i++) {
    const health = await fetch(UPSTREAM + '/health', {signal: AbortSignal.timeout(1000)}).catch(() => null);
    if (health?.ok && (await health.text()) === 'ok') {
      server = createApp(pool).listen(Number(process.env.PORT || 3000), '::');
      return;
    }
    await sleep(250);
  }
  child.kill();
  throw new Error('MCP failed to start');
}

module.exports = {createApp, schema};
if (require.main === module) start().catch(err => {
  console.error('OAuth startup failed', err.code || err.name);
  process.exit(1);
});

