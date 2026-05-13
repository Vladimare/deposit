import crypto from 'crypto';

const PBKDF2_ITERATIONS = 100_000;
const KEY_LENGTH = 32; // 256 bits
const ALGORITHM = 'aes-256-gcm';

export interface Encrypted {
  iv: string;
  tag: string;
  data: string;
}

/** Derive a 256-bit AES key from a password and salt using PBKDF2-SHA256. */
export function deriveKey(password: string, salt: Buffer): Buffer {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
}

/** Generate a cryptographically random salt. */
export function generateSalt(): Buffer {
  return crypto.randomBytes(32);
}

/** Encrypt a plaintext string with AES-256-GCM. */
export function encrypt(plaintext: string, key: Buffer): Encrypted {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv) as crypto.CipherGCM;
  let data = cipher.update(plaintext, 'utf8', 'hex');
  data += cipher.final('hex');
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data,
  };
}

/** Decrypt an AES-256-GCM ciphertext back to plaintext. */
export function decrypt(encrypted: Encrypted, key: Buffer): string {
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(encrypted.iv, 'hex'),
  ) as crypto.DecipherGCM;
  decipher.setAuthTag(Buffer.from(encrypted.tag, 'hex'));
  let plaintext = decipher.update(encrypted.data, 'hex', 'utf8');
  plaintext += decipher.final('utf8');
  return plaintext;
}

/** Hash a password with PBKDF2-SHA512 for authentication verification. */
export function hashPassword(password: string, salt: Buffer): string {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, 64, 'sha512').toString('hex');
}
