import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'deposit-integrity-'));
const vaultFile = path.join(dir, 'vault.json');
process.env.DATA_FILE = vaultFile;
process.env.NODE_ENV = 'test';

import app from '../src/app';
import { addEntry, changeMasterPassword, getDerivedKey, getEntries, initializeVault,
  isInitialized, verifyPassword, VaultStorageError } from '../src/storage';

const MASTER = 'synthetic-original-master';
const NEW = 'synthetic-rotated-master';
const entry = { name: 'Example', url: '', login: '', password: 'synthetic-secret', notes: '' };

async function session() {
  const status = await request(app).get('/api/auth/status');
  expect(status.status).toBe(200);
  const cookies = status.headers['set-cookie'] as unknown as string[];
  return { cookie: cookies.map(c => c.split(';')[0]).join('; '), csrf: status.body.csrfToken as string };
}

async function login(password: string) {
  const s = await session();
  const response = await request(app).post('/api/auth/login')
    .set('Cookie', s.cookie).set('X-CSRF-Token', s.csrf).send({ password });
  expect(response.status).toBe(200);
  return s;
}

afterEach(() => {
  jest.restoreAllMocks();
  for (const file of fs.readdirSync(dir)) fs.rmSync(path.join(dir, file), { recursive: true, force: true });
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe('vault failure handling', () => {
  it.each(['{"broken":', 'null', '{}', '{"salt":"not-a-salt","entries":[]}'])(
    'does not treat invalid stored data as first run: %s', async invalid => {
      const s = await session();
      fs.writeFileSync(vaultFile, invalid);
      expect(() => isInitialized()).toThrow(VaultStorageError);
      expect(() => initializeVault(MASTER)).toThrow(VaultStorageError);
      expect((await request(app).get('/api/auth/status')).status).toBe(503);
      const response = await request(app).post('/api/auth/login')
        .set('Cookie', s.cookie).set('X-CSRF-Token', s.csrf).send({ password: MASTER });
      expect(response.status).toBe(503);
      expect(fs.readFileSync(vaultFile, 'utf8')).toBe(invalid);
    },
  );

  it('rejects unreadable storage rather than initializing it', async () => {
    const s = await session();
    fs.mkdirSync(vaultFile);
    expect((await request(app).get('/api/auth/status')).status).toBe(503);
    expect((await request(app).post('/api/auth/login')
      .set('Cookie', s.cookie).set('X-CSRF-Token', s.csrf).send({ password: MASTER })).status).toBe(503);
    expect(fs.statSync(vaultFile).isDirectory()).toBe(true);
  });

  it('rejects a malformed entry in an otherwise valid vault', () => {
    initializeVault(MASTER);
    const value = JSON.parse(fs.readFileSync(vaultFile, 'utf8'));
    value.entries.push({ id: 'bad-entry' });
    const previous = JSON.stringify(value);
    fs.writeFileSync(vaultFile, previous);
    expect(() => isInitialized()).toThrow(VaultStorageError);
    expect(() => initializeVault(NEW)).toThrow(VaultStorageError);
    expect(fs.readFileSync(vaultFile, 'utf8')).toBe(previous);
  });

  it('preserves a dangling symlink without following or replacing it', () => {
    if (process.platform === 'win32') return;
    fs.symlinkSync(path.join(dir, 'missing.json'), vaultFile);
    expect(() => initializeVault(MASTER)).toThrow(VaultStorageError);
    expect(fs.lstatSync(vaultFile).isSymbolicLink()).toBe(true);
  });

  it('will not initialize over a valid existing vault', () => {
    initializeVault(MASTER);
    const previous = fs.readFileSync(vaultFile);
    expect(() => initializeVault(NEW)).toThrow(VaultStorageError);
    expect(fs.readFileSync(vaultFile)).toEqual(previous);
    expect(verifyPassword(MASTER)).toBe(true);
  });

  it('preserves the prior file and credentials if atomic rename fails during rotation', () => {
    initializeVault(MASTER);
    addEntry(entry, getDerivedKey(MASTER));
    const previous = fs.readFileSync(vaultFile);
    const rename = jest.spyOn(fs, 'renameSync').mockImplementation(() => { throw new Error('simulated write failure'); });
    expect(() => changeMasterPassword(MASTER, NEW)).toThrow(VaultStorageError);
    rename.mockRestore();
    expect(fs.readFileSync(vaultFile)).toEqual(previous);
    expect(fs.readdirSync(dir)).toEqual(['vault.json']);
    expect(verifyPassword(MASTER)).toBe(true);
    expect(verifyPassword(NEW)).toBe(false);
    expect(getEntries(getDerivedKey(MASTER))[0]).toMatchObject(entry);
  });

  it('preserves the prior file on temporary-file write failure', () => {
    initializeVault(MASTER);
    const previous = fs.readFileSync(vaultFile);
    const write = jest.spyOn(fs, 'writeFileSync').mockImplementation(() => { throw new Error('simulated write failure'); });
    expect(() => addEntry(entry, getDerivedKey(MASTER))).toThrow(VaultStorageError);
    write.mockRestore();
    expect(fs.readFileSync(vaultFile)).toEqual(previous);
    expect(fs.readdirSync(dir)).toEqual(['vault.json']);
  });

  it('writes private vault files on Unix', () => {
    initializeVault(MASTER);
    addEntry(entry, getDerivedKey(MASTER));
    if (process.platform !== 'win32') expect(fs.statSync(vaultFile).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dir)).toEqual(['vault.json']);
  });
});

describe('master-password rotation', () => {
  it('keeps the rotating session valid and rejects other sessions for every vault operation', async () => {
    const a = await login(MASTER);
    const b = await login(MASTER);
    const c = await login(MASTER);
    const created = await request(app).post('/api/entries')
      .set('Cookie', a.cookie).set('X-CSRF-Token', a.csrf).send(entry);
    expect(created.status).toBe(201);
    const id = created.body.id as string;

    const rotation = await request(app).post('/api/auth/change-password')
      .set('Cookie', a.cookie).set('X-CSRF-Token', a.csrf)
      .send({ currentPassword: MASTER, newPassword: NEW });
    expect(rotation.status).toBe(200);
    const afterRotation = fs.readFileSync(vaultFile);

    // Check a direct write before the stale session has queried status.
    expect((await request(app).post('/api/entries')
      .set('Cookie', b.cookie).set('X-CSRF-Token', b.csrf).send(entry)).status).toBe(401);
    expect((await request(app).get('/api/auth/status').set('Cookie', c.cookie)).body.authenticated).toBe(false);
    expect((await request(app).get('/api/entries').set('Cookie', c.cookie)).status).toBe(401);
    expect((await request(app).get('/api/entries/export').set('Cookie', c.cookie)).status).toBe(401);
    expect((await request(app).put('/api/entries/' + id)
      .set('Cookie', c.cookie).set('X-CSRF-Token', c.csrf).send({ password: 'changed' })).status).toBe(401);
    expect((await request(app).delete('/api/entries/' + id)
      .set('Cookie', c.cookie).set('X-CSRF-Token', c.csrf)).status).toBe(401);
    expect((await request(app).post('/api/entries/import')
      .set('Cookie', c.cookie).set('X-CSRF-Token', c.csrf)
      .send({ data: 'name,password\nexample,synthetic' })).status).toBe(401);
    expect((await request(app).post('/api/auth/change-password')
      .set('Cookie', c.cookie).set('X-CSRF-Token', c.csrf)
      .send({ currentPassword: NEW, newPassword: 'another-password' })).status).toBe(401);
    expect(fs.readFileSync(vaultFile)).toEqual(afterRotation);

    const entries = await request(app).get('/api/entries').set('Cookie', a.cookie);
    expect(entries.status).toBe(200);
    expect(entries.body).toHaveLength(1);
    expect(entries.body[0]).toMatchObject(entry);
    const fresh = await login(NEW);
    expect((await request(app).get('/api/entries').set('Cookie', fresh.cookie)).body[0]).toMatchObject(entry);
    expect((await request(app).post('/api/auth/login')
      .set('Cookie', b.cookie).set('X-CSRF-Token', b.csrf).send({ password: MASTER })).status).toBe(401);
  });
});
