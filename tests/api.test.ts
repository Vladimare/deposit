import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';

// Use an isolated temp vault for each test run
const tmpFile = path.join(os.tmpdir(), `deposit-api-test-${process.pid}.json`);
process.env.DATA_FILE = tmpFile;
process.env.NODE_ENV = 'test';

import app from '../src/app';

const MASTER_PW = 'integration-test-password!';

/** Helper: GET /api/auth/status and return { csrfToken, cookie }. */
async function getSession(): Promise<{ csrfToken: string; cookie: string }> {
  const res = await request(app).get('/api/auth/status');
  const csrfToken = res.body.csrfToken as string;
  const rawCookie = res.headers['set-cookie'];
  // Capture ALL cookies (session + xsrf-token) so the Cookie header sent on
  // subsequent requests includes both.
  const cookies = Array.isArray(rawCookie) ? rawCookie : rawCookie ? [rawCookie] : [];
  const cookie = cookies.map((c: string) => c.split(';')[0]).join('; ');
  return { csrfToken, cookie };
}

/** Helper: login and return { csrfToken, cookie } for subsequent requests. */
async function login(password = MASTER_PW): Promise<{ csrfToken: string; cookie: string }> {
  const { csrfToken, cookie: initialCookie } = await getSession();
  const loginRes = await request(app)
    .post('/api/auth/login')
    .set('Cookie', initialCookie)
    .set('X-CSRF-Token', csrfToken)
    .send({ password });

  // session.regenerate() gives the login response a new connect.sid.
  // Merge new cookies from the login response over the pre-login cookies so
  // subsequent requests use the authenticated session ID.
  const rawSet = loginRes.headers['set-cookie'];
  const newCookies: string[] = Array.isArray(rawSet) ? rawSet : rawSet ? [rawSet] : [];

  const cookieMap = new Map<string, string>();
  initialCookie.split('; ').forEach((pair) => {
    const eq = pair.indexOf('=');
    if (eq > -1) cookieMap.set(pair.slice(0, eq), pair.slice(eq + 1));
  });
  newCookies.forEach((header) => {
    const nameVal = header.split(';')[0].trim();
    const eq = nameVal.indexOf('=');
    if (eq > -1) cookieMap.set(nameVal.slice(0, eq), nameVal.slice(eq + 1));
  });

  const mergedCookie = Array.from(cookieMap.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
  return { csrfToken, cookie: mergedCookie };
}

afterEach(() => {
  if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
});

// ── Auth routes ───────────────────────────────────────────────────────────────

describe('GET /api/auth/status', () => {
  it('returns initialized=false before first login', async () => {
    const res = await request(app).get('/api/auth/status');
    expect(res.status).toBe(200);
    expect(res.body.initialized).toBe(false);
    expect(res.body.authenticated).toBe(false);
    expect(typeof res.body.csrfToken).toBe('string');
  });

  it('returns initialized=true after vault creation', async () => {
    const { cookie } = await login();
    const res = await request(app).get('/api/auth/status').set('Cookie', cookie);
    expect(res.body.initialized).toBe(true);
    expect(res.body.authenticated).toBe(true);
  });
});

describe('POST /api/auth/login', () => {
  it('initializes vault and returns success on first login', async () => {
    const { csrfToken, cookie } = await getSession();
    const res = await request(app)
      .post('/api/auth/login')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ password: MASTER_PW });
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
  });

  it('rejects wrong password with 401', async () => {
    await login(); // Initialize vault
    const { csrfToken, cookie } = await getSession();
    const res = await request(app)
      .post('/api/auth/login')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ password: 'wrong-password' });
    expect(res.status).toBe(401);
    expect(res.body.error).toBeTruthy();
  });

  it('returns 400 when password is missing', async () => {
    const { csrfToken, cookie } = await getSession();
    const res = await request(app)
      .post('/api/auth/login')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({});
    expect(res.status).toBe(400);
  });

  it('returns 403 when CSRF token is missing', async () => {
    const { cookie } = await getSession();
    const res = await request(app)
      .post('/api/auth/login')
      .set('Cookie', cookie)
      .send({ password: MASTER_PW });
    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/CSRF/i);
  });
});

describe('POST /api/auth/logout', () => {
  it('destroys session', async () => {
    const { csrfToken, cookie } = await login();
    const res = await request(app)
      .post('/api/auth/logout')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);

    // Session should no longer be authenticated
    const status = await request(app).get('/api/auth/status').set('Cookie', cookie);
    expect(status.body.authenticated).toBe(false);
  });
});

// ── Entries routes ────────────────────────────────────────────────────────────

describe('Entries CRUD (unauthenticated)', () => {
  it('GET /api/entries returns 401 when not logged in', async () => {
    const res = await request(app).get('/api/entries');
    expect(res.status).toBe(401);
  });

  it('POST /api/entries returns 401 when not logged in', async () => {
    const { csrfToken, cookie } = await getSession();
    const res = await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'Test', password: 'pw' });
    expect(res.status).toBe(401);
  });
});

describe('Entries CRUD (authenticated)', () => {
  let cookie: string;
  let csrfToken: string;

  beforeEach(async () => {
    ({ cookie, csrfToken } = await login());
  });

  it('GET /api/entries returns empty array initially', async () => {
    const res = await request(app).get('/api/entries').set('Cookie', cookie);
    expect(res.status).toBe(200);
    expect(res.body).toEqual([]);
  });

  it('POST /api/entries creates an entry and returns its id', async () => {
    const res = await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'GitHub', url: 'https://github.com', login: 'user', password: 's3cr3t', notes: 'note' });
    expect(res.status).toBe(201);
    expect(typeof res.body.id).toBe('string');
  });

  it('GET /api/entries lists created entries with decrypted passwords', async () => {
    await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'Google', url: 'https://google.com', login: 'u@g.com', password: 'gpass', notes: '' });

    const res = await request(app).get('/api/entries').set('Cookie', cookie);
    expect(res.status).toBe(200);
    expect(res.body).toHaveLength(1);
    expect(res.body[0]).toMatchObject({ name: 'Google', password: 'gpass', login: 'u@g.com' });
  });

  it('POST /api/entries returns 400 when name is missing', async () => {
    const res = await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ password: 'pw' });
    expect(res.status).toBe(400);
  });

  it('PUT /api/entries/:id updates an entry', async () => {
    const { body: { id } } = await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'OldName', url: '', login: '', password: 'oldpw', notes: '' });

    const putRes = await request(app)
      .put(`/api/entries/${id}`)
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'NewName', password: 'newpw' });
    expect(putRes.status).toBe(200);
    expect(putRes.body.success).toBe(true);

    const [entry] = (await request(app).get('/api/entries').set('Cookie', cookie)).body;
    expect(entry.name).toBe('NewName');
    expect(entry.password).toBe('newpw');
  });

  it('PUT /api/entries/:id returns 404 for non-existent id', async () => {
    const res = await request(app)
      .put('/api/entries/non-existent')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'X' });
    expect(res.status).toBe(404);
  });

  it('DELETE /api/entries/:id removes the entry', async () => {
    const { body: { id } } = await request(app)
      .post('/api/entries')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken)
      .send({ name: 'ToDelete', url: '', login: '', password: 'pw', notes: '' });

    const delRes = await request(app)
      .delete(`/api/entries/${id}`)
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken);
    expect(delRes.status).toBe(200);

    const entries = (await request(app).get('/api/entries').set('Cookie', cookie)).body;
    expect(entries).toHaveLength(0);
  });

  it('DELETE /api/entries/:id returns 404 for non-existent id', async () => {
    const res = await request(app)
      .delete('/api/entries/non-existent')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrfToken);
    expect(res.status).toBe(404);
  });
});
