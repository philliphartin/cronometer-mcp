// Run with node --test cloud-oauth.test.cjs. No external DB or diary credentials.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {DatabaseSync} = require('node:sqlite');
const http = require('node:http');
const {once} = require('node:events');
const owner = crypto.randomBytes(32).toString('hex');
const issuer = 'https://cloud.test';
process.env.APP_URL = issuer;
process.env.MCP_BEARER_TOKEN = owner;
const {createApp, schema} = require('./cloud-oauth.cjs');

test('ChatGPT registration, consent, PKCE, token rotation and MCP authentication', async t => {
  const sql = new DatabaseSync(':memory:');
  t.after(() => sql.close());
  sql.exec(schema);
  const db = {
    async connect() { return this; },
    release() {},
    async query(statement, args = []) {
      const params = [];
      const query = statement.replace(/\$(\d+)/g, (_, i) => {params.push(args[i-1]); return '?';});
      return {rows:sql.prepare(query).all(...params)};
    }
  };
  async function listen(handler) {
    const server = http.createServer(handler).listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.close());
    return 'http://127.0.0.1:' + server.address().port;
  }
  const upstream = await listen((req, res) => {
    assert.equal(req.url, '/mcp');
    assert.notEqual(req.headers.authorization, 'Bearer ' + owner);
    res.setHeader('Content-Type','application/json');
    res.end('{"ok":true}');
  });
  const base = await listen(createApp(db, upstream));
  const get = path => fetch(base + path);
  const post = (path, body, token) => fetch(base + path, {method:'POST', redirect:'manual',
    headers:{'Content-Type':'application/json', ...(token && {Authorization:'Bearer '+token})},
    body:JSON.stringify(body)});
  const meta = await (await get('/.well-known/oauth-protected-resource/mcp')).json();
  assert.equal(meta.resource, issuer + '/mcp');
  const oauth = await (await get('/.well-known/oauth-authorization-server')).json();
  assert.equal(oauth.issuer, issuer);
  assert.equal(oauth.authorization_response_iss_parameter_supported, true);
  assert.equal((await post('/mcp', {})).status, 401);
  assert.equal((await post('/mcp', {}, owner)).status, 200);
  assert.equal((await post('/register', {redirect_uris:['https://invalid.test']})).status, 400);
  const redirect_uri = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const {client_id,client_secret} = await (await post('/register', {redirect_uris:[redirect_uri]})).json();
  assert.ok(client_id && client_secret);
  const code_verifier = crypto.randomBytes(32).toString('base64url');
  const params = {client_id,redirect_uri,resource:meta.resource,scope:'cronometer',state:'abc',
    response_type:'code', code_challenge_method:'S256',
    code_challenge:crypto.createHash('sha256').update(code_verifier).digest('base64url')};
  assert.equal((await get('/authorize?' + new URLSearchParams(params))).status, 200);
  assert.equal((await post('/authorize', {...params,password:'bad'})).status, 401);
  assert.equal((await post('/authorize', {...params,resource:issuer,password:owner})).status, 400);
  const response = await fetch(base + '/authorize', {method:'POST', redirect:'manual',
    body:new URLSearchParams({...params,password:owner})});
  const target = new URL(response.headers.get('location'));
  assert.equal(target.searchParams.get('iss'),issuer);
  assert.equal(target.searchParams.get('state'),'abc');
  const token = {client_id,client_secret,code_verifier,grant_type:'authorization_code',
    redirect_uri,code:target.searchParams.get('code'),resource:meta.resource};
  assert.equal((await post('/token',{...token,code_verifier:owner})).status,400);
  assert.equal((await post('/token',{...token,client_secret:'bad'})).status,401);
  const {access_token, refresh_token} = await (await post('/token',token)).json();
  assert.equal((await post('/token',token)).status,400);
  assert.equal((await post('/mcp',{},access_token)).status,200);
  assert.equal((await post('/mcp',{},refresh_token)).status,401);
  const refresh = {client_id,client_secret,grant_type:'refresh_token',refresh_token};
  const rotated = await (await post('/token',refresh)).json();
  assert.ok(rotated.refresh_token && rotated.refresh_token !== refresh_token);
  assert.equal((await post('/token',refresh)).status,400);
  assert.equal((await post('/mcp',{},rotated.access_token)).status,200);
  sql.exec('UPDATE oauth_grants SET expires_at = 0');
  assert.equal((await post('/mcp',{},rotated.access_token)).status,401);
});

