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

function readVault(): Vault | null {
  try {
    if (!fs.existsSync(DATA_FILE)) return null;
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) as Vault;
  } catch {
    return null;
  }
}

function writeVault(vault: Vault): void {
  const dir = path.dirname(DATA_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(vault, null, 2), 'utf8');
}

export function isInitialized(): boolean {
  return readVault() !== null;
}

export function initializeVault(masterPassword: string): void {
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
