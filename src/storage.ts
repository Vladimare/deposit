import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { v4 as uuidv4 } from 'uuid';
import { encrypt, decrypt, deriveKey, generateSalt, hashPassword, Encrypted } from './crypto';

export interface EntryDecrypted {
  id: string;
  name: string;
  url: string;
  login: string;
  password: string;
  notes: string;
}

interface EntryStored {
  id: string;
  name: string;
  url: string;
  login: string;
  passwordEnc: Encrypted;
  notesEnc: Encrypted;
}

interface Vault {
  salt: string;
  hashSalt: string;
  passwordHash: string;
  entries: EntryStored[];
}

const DATA_FILE = process.env.DATA_FILE ?? path.join(process.cwd(), 'data', 'vault.json');

/** Storage faults must never be mistaken for a missing, uninitialized vault. */
export class VaultStorageError extends Error {
  constructor() {
    super('Vault storage is unavailable or invalid');
    this.name = 'VaultStorageError';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isHex(value: unknown, length?: number): value is string {
  return typeof value === 'string' && value.length % 2 === 0 &&
    (length === undefined || value.length === length) && /^[0-9a-f]*$/i.test(value);
}

function isEncrypted(value: unknown): value is Encrypted {
  return isRecord(value) && isHex(value.iv, 24) && isHex(value.tag, 32) && isHex(value.data);
}

function isVault(value: unknown): value is Vault {
  if (!isRecord(value) || !isHex(value.salt, 64) || !isHex(value.hashSalt, 64) ||
      !isHex(value.passwordHash, 128) || !Array.isArray(value.entries)) return false;
  const ids = new Set<string>();
  return value.entries.every((entry: unknown) => {
    if (!isRecord(entry) || typeof entry.id !== 'string' || !entry.id || ids.has(entry.id) ||
        typeof entry.name !== 'string' || typeof entry.url !== 'string' ||
        typeof entry.login !== 'string' || !isEncrypted(entry.passwordEnc) ||
        !isEncrypted(entry.notesEnc)) return false;
    ids.add(entry.id);
    return true;
  });
}

function readVault(): Vault | null {
  try {
    // Only an absent path is first-run state. Reject special files and symlinks
    // (an atomic rename over a symlink would replace the link, not its target).
    if (!fs.lstatSync(DATA_FILE).isFile()) throw new VaultStorageError();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw new VaultStorageError();
  }

  try {
    const contents = fs.readFileSync(DATA_FILE, 'utf8');
    const value: unknown = JSON.parse(contents);
    if (!isVault(value)) throw new VaultStorageError();
    return value;
  } catch {
    throw new VaultStorageError();
  }
}

function writeVault(vault: Vault): void {
  if (!isVault(vault)) throw new VaultStorageError();
  const dir = path.dirname(DATA_FILE);
  const temp = path.join(dir, `.${path.basename(DATA_FILE)}.${crypto.randomUUID()}.tmp`);
  let fd: number | undefined;
  let created = false;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = fs.openSync(temp, 'wx', 0o600);
    created = true;
    fs.writeFileSync(fd, JSON.stringify(vault, null, 2), 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    // Same-directory rename is atomic: until it succeeds, the old vault is intact.
    fs.renameSync(temp, DATA_FILE);
    created = false;
    if (process.platform !== 'win32') {
      const dirFd = fs.openSync(dir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    }
  } catch {
    throw new VaultStorageError();
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* preserve the original storage error */ }
    }
    if (created) {
      try { fs.unlinkSync(temp); } catch { /* a failed cleanup must not mask the storage error */ }
    }
  }
}

/** The encryption salt changes on every initialization and master-password rotation. */
export function getVaultGeneration(): string | null {
  return readVault()?.salt ?? null;
}

export function isInitialized(): boolean {
  return getVaultGeneration() !== null;
}

export function initializeVault(masterPassword: string): void {
  if (readVault() !== null) throw new VaultStorageError();
  const salt = generateSalt();
  const hashSalt = generateSalt();
  const vault: Vault = {
    salt: salt.toString('hex'),
    hashSalt: hashSalt.toString('hex'),
    passwordHash: hashPassword(masterPassword, hashSalt),
    entries: [],
  };
  writeVault(vault);
}

export function verifyPassword(masterPassword: string): boolean {
  const vault = readVault();
  if (!vault) return false;
  const hashSalt = Buffer.from(vault.hashSalt, 'hex');
  const hash = hashPassword(masterPassword, hashSalt);
  // Constant-time comparison to prevent timing attacks
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(vault.passwordHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function changeMasterPassword(currentPassword: string, newPassword: string): boolean {
  const vault = readVault();
  if (!vault) return false;

  const hashSalt = Buffer.from(vault.hashSalt, 'hex');
  const currentHash = hashPassword(currentPassword, hashSalt);
  const a = Buffer.from(currentHash, 'hex');
  const b = Buffer.from(vault.passwordHash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  const oldKey = deriveKey(currentPassword, Buffer.from(vault.salt, 'hex'));
  const newSalt = generateSalt();
  const newHashSalt = generateSalt();
  const newKey = deriveKey(newPassword, newSalt);

  let reencryptedEntries: EntryStored[];
  try {
    reencryptedEntries = vault.entries.map((entry) => ({
      ...entry,
      passwordEnc: encrypt(decrypt(entry.passwordEnc, oldKey), newKey),
      notesEnc: encrypt(decrypt(entry.notesEnc, oldKey), newKey),
    }));
  } catch {
    throw new Error('Failed to re-encrypt vault entries');
  }

  vault.entries = reencryptedEntries;
  vault.salt = newSalt.toString('hex');
  vault.hashSalt = newHashSalt.toString('hex');
  vault.passwordHash = hashPassword(newPassword, newHashSalt);
  writeVault(vault);
  return true;
}

export function getDerivedKey(masterPassword: string): Buffer {
  const vault = readVault();
  if (!vault) throw new Error('Vault not initialized');
  return deriveKey(masterPassword, Buffer.from(vault.salt, 'hex'));
}

function decryptEntry(stored: EntryStored, key: Buffer): EntryDecrypted {
  return {
    id: stored.id,
    name: stored.name,
    url: stored.url,
    login: stored.login,
    password: decrypt(stored.passwordEnc, key),
    notes: decrypt(stored.notesEnc, key),
  };
}

export function getEntries(key: Buffer): EntryDecrypted[] {
  const vault = readVault();
  if (!vault) return [];
  return vault.entries.map((e) => decryptEntry(e, key));
}

export function addEntry(
  entry: Omit<EntryDecrypted, 'id'>,
  key: Buffer,
): string {
  const vault = readVault();
  if (!vault) throw new Error('Vault not initialized');
  const id = uuidv4();
  vault.entries.push({
    id,
    name: entry.name,
    url: entry.url,
    login: entry.login,
    passwordEnc: encrypt(entry.password, key),
    notesEnc: encrypt(entry.notes, key),
  });
  writeVault(vault);
  return id;
}

export function updateEntry(
  id: string,
  fields: Partial<Omit<EntryDecrypted, 'id'>>,
  key: Buffer,
): boolean {
  const vault = readVault();
  if (!vault) return false;
  const idx = vault.entries.findIndex((e) => e.id === id);
  if (idx === -1) return false;
  const existing = vault.entries[idx];
  vault.entries[idx] = {
    id: existing.id,
    name: fields.name ?? existing.name,
    url: fields.url ?? existing.url,
    login: fields.login ?? existing.login,
    passwordEnc:
      fields.password !== undefined
        ? encrypt(fields.password, key)
        : existing.passwordEnc,
    notesEnc:
      fields.notes !== undefined
        ? encrypt(fields.notes, key)
        : existing.notesEnc,
  };
  writeVault(vault);
  return true;
}

export function deleteEntry(id: string): boolean {
  const vault = readVault();
  if (!vault) return false;
  const idx = vault.entries.findIndex((e) => e.id === id);
  if (idx === -1) return false;
  vault.entries.splice(idx, 1);
  writeVault(vault);
  return true;
}
