import fs from 'fs';
import os from 'os';
import path from 'path';

// Point storage at a temp file so tests are isolated
const tmpFile = path.join(os.tmpdir(), `deposit-test-${process.pid}.json`);
process.env.DATA_FILE = tmpFile;

// Import AFTER setting env var so the module reads the correct path
import {
  isInitialized,
  initializeVault,
  verifyPassword,
  getDerivedKey,
  changeMasterPassword,
  getEntries,
  addEntry,
  updateEntry,
  deleteEntry,
} from '../src/storage';

const MASTER_PW = 'test-master-password!';

afterEach(() => {
  // Remove vault file between tests
  if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
});

describe('storage', () => {
  describe('isInitialized', () => {
    it('returns false before initialization', () => {
      expect(isInitialized()).toBe(false);
    });

    it('returns true after initializeVault', () => {
      initializeVault(MASTER_PW);
      expect(isInitialized()).toBe(true);
    });
  });

  describe('initializeVault / verifyPassword', () => {
    it('accepts the correct master password', () => {
      initializeVault(MASTER_PW);
      expect(verifyPassword(MASTER_PW)).toBe(true);
    });

    it('rejects wrong passwords', () => {
      initializeVault(MASTER_PW);
      expect(verifyPassword('wrong-password')).toBe(false);
    });

    it('returns false when vault does not exist', () => {
      expect(verifyPassword(MASTER_PW)).toBe(false);
    });
  });

  describe('getDerivedKey', () => {
    it('returns a 32-byte Buffer', () => {
      initializeVault(MASTER_PW);
      const key = getDerivedKey(MASTER_PW);
      expect(key).toBeInstanceOf(Buffer);
      expect(key.length).toBe(32);
    });

    it('is deterministic for the same vault + password', () => {
      initializeVault(MASTER_PW);
      const k1 = getDerivedKey(MASTER_PW);
      const k2 = getDerivedKey(MASTER_PW);
      expect(k1.toString('hex')).toBe(k2.toString('hex'));
    });

    it('throws when vault is not initialized', () => {
      expect(() => getDerivedKey(MASTER_PW)).toThrow('Vault not initialized');
    });
  });

  describe('changeMasterPassword', () => {
    it('changes password and keeps entries decryptable with the new key', () => {
      initializeVault(MASTER_PW);
      const oldKey = getDerivedKey(MASTER_PW);
      addEntry(
        { name: 'GitHub', url: 'https://github.com', login: 'user', password: 'secret', notes: 'note' },
        oldKey,
      );

      expect(changeMasterPassword(MASTER_PW, 'new-master-password')).toBe(true);
      expect(verifyPassword(MASTER_PW)).toBe(false);
      expect(verifyPassword('new-master-password')).toBe(true);

      const newKey = getDerivedKey('new-master-password');
      const entries = getEntries(newKey);
      expect(entries).toHaveLength(1);
      expect(entries[0]).toMatchObject({
        name: 'GitHub',
        login: 'user',
        password: 'secret',
        notes: 'note',
      });
    });

    it('returns false for wrong current password', () => {
      initializeVault(MASTER_PW);
      expect(changeMasterPassword('wrong-password', 'new-master-password')).toBe(false);
      expect(verifyPassword(MASTER_PW)).toBe(true);
    });

    it('re-encrypts multiple entries', () => {
      initializeVault(MASTER_PW);
      const oldKey = getDerivedKey(MASTER_PW);
      addEntry({ name: 'A', url: '', login: 'a', password: 'pa', notes: 'na' }, oldKey);
      addEntry({ name: 'B', url: '', login: 'b', password: 'pb', notes: 'nb' }, oldKey);

      expect(changeMasterPassword(MASTER_PW, 'new-master-password')).toBe(true);

      const newKey = getDerivedKey('new-master-password');
      const entries = getEntries(newKey);
      expect(entries).toHaveLength(2);
      expect(entries.map((entry) => entry.name)).toEqual(['A', 'B']);
      expect(entries.map((entry) => entry.password)).toEqual(['pa', 'pb']);
      expect(entries.map((entry) => entry.notes)).toEqual(['na', 'nb']);
    });

    it('returns false when vault is not initialized', () => {
      expect(changeMasterPassword(MASTER_PW, 'new-master-password')).toBe(false);
    });
  });

  describe('CRUD entries', () => {
    let key: Buffer;

    beforeEach(() => {
      initializeVault(MASTER_PW);
      key = getDerivedKey(MASTER_PW);
    });

    it('returns empty list initially', () => {
      expect(getEntries(key)).toEqual([]);
    });

    it('addEntry stores and retrieves a decrypted entry', () => {
      const id = addEntry(
        { name: 'GitHub', url: 'https://github.com', login: 'user', password: 's3cr3t', notes: 'note' },
        key,
      );
      expect(id).toBeTruthy();
      const entries = getEntries(key);
      expect(entries).toHaveLength(1);
      expect(entries[0]).toMatchObject({
        id,
        name: 'GitHub',
        url: 'https://github.com',
        login: 'user',
        password: 's3cr3t',
        notes: 'note',
      });
    });

    it('addEntry encrypts password in vault file', () => {
      addEntry(
        { name: 'Test', url: '', login: 'u', password: 'plaintext-pw', notes: '' },
        key,
      );
      const raw = fs.readFileSync(tmpFile, 'utf8');
      expect(raw).not.toContain('plaintext-pw');
    });

    it('updateEntry modifies existing entry', () => {
      const id = addEntry(
        { name: 'Old', url: '', login: 'u', password: 'oldpass', notes: '' },
        key,
      );
      const ok = updateEntry(id, { name: 'New', password: 'newpass' }, key);
      expect(ok).toBe(true);
      const [entry] = getEntries(key);
      expect(entry.name).toBe('New');
      expect(entry.password).toBe('newpass');
    });

    it('updateEntry returns false for unknown id', () => {
      expect(updateEntry('non-existent-id', { name: 'X' }, key)).toBe(false);
    });

    it('deleteEntry removes an entry', () => {
      const id = addEntry(
        { name: 'Tmp', url: '', login: '', password: 'pw', notes: '' },
        key,
      );
      expect(deleteEntry(id)).toBe(true);
      expect(getEntries(key)).toHaveLength(0);
    });

    it('deleteEntry returns false for unknown id', () => {
      expect(deleteEntry('non-existent-id')).toBe(false);
    });

    it('multiple entries coexist independently', () => {
      addEntry({ name: 'A', url: '', login: '', password: 'pa', notes: '' }, key);
      addEntry({ name: 'B', url: '', login: '', password: 'pb', notes: '' }, key);
      addEntry({ name: 'C', url: '', login: '', password: 'pc', notes: '' }, key);
      const entries = getEntries(key);
      expect(entries).toHaveLength(3);
      expect(entries.map((e) => e.name)).toEqual(['A', 'B', 'C']);
    });
  });
});
