import { encrypt, decrypt, deriveKey, generateSalt, hashPassword } from '../src/crypto';

describe('crypto', () => {
  const password = 'my-master-password';

  describe('generateSalt', () => {
    it('returns a 32-byte Buffer', () => {
      const salt = generateSalt();
      expect(salt).toBeInstanceOf(Buffer);
      expect(salt.length).toBe(32);
    });

    it('generates different salts each call', () => {
      const a = generateSalt();
      const b = generateSalt();
      expect(a.toString('hex')).not.toBe(b.toString('hex'));
    });
  });

  describe('deriveKey', () => {
    it('returns a 32-byte Buffer', () => {
      const key = deriveKey(password, generateSalt());
      expect(key).toBeInstanceOf(Buffer);
      expect(key.length).toBe(32);
    });

    it('is deterministic for the same password and salt', () => {
      const salt = generateSalt();
      const k1 = deriveKey(password, salt);
      const k2 = deriveKey(password, salt);
      expect(k1.toString('hex')).toBe(k2.toString('hex'));
    });

    it('differs for different salts', () => {
      const k1 = deriveKey(password, generateSalt());
      const k2 = deriveKey(password, generateSalt());
      expect(k1.toString('hex')).not.toBe(k2.toString('hex'));
    });
  });

  describe('encrypt / decrypt', () => {
    const key = deriveKey(password, generateSalt());

    it('encrypts to a non-empty hex data string', () => {
      const enc = encrypt('hello world', key);
      expect(enc.data).toBeTruthy();
      expect(enc.iv).toHaveLength(24);   // 12 bytes → 24 hex chars
      expect(enc.tag).toHaveLength(32);  // 16 bytes → 32 hex chars
    });

    it('decrypts back to the original plaintext', () => {
      const plaintext = 'super-secret-password-123!';
      const enc = encrypt(plaintext, key);
      expect(decrypt(enc, key)).toBe(plaintext);
    });

    it('encrypts empty string correctly', () => {
      const enc = encrypt('', key);
      expect(decrypt(enc, key)).toBe('');
    });

    it('produces different ciphertexts for the same plaintext (random IV)', () => {
      const enc1 = encrypt('test', key);
      const enc2 = encrypt('test', key);
      expect(enc1.iv).not.toBe(enc2.iv);
      expect(enc1.data).not.toBe(enc2.data);
    });

    it('throws when tampered ciphertext is decrypted', () => {
      const enc = encrypt('original', key);
      const tampered = { ...enc, data: enc.data.slice(0, -2) + 'ff' };
      expect(() => decrypt(tampered, key)).toThrow();
    });
  });

  describe('hashPassword', () => {
    it('returns a 128-character hex string (64 bytes SHA-512)', () => {
      const salt = generateSalt();
      const hash = hashPassword(password, salt);
      expect(hash).toHaveLength(128);
    });

    it('is deterministic for the same password and salt', () => {
      const salt = generateSalt();
      const h1 = hashPassword(password, salt);
      const h2 = hashPassword(password, salt);
      expect(h1).toBe(h2);
    });

    it('differs for different passwords', () => {
      const salt = generateSalt();
      const h1 = hashPassword('password1', salt);
      const h2 = hashPassword('password2', salt);
      expect(h1).not.toBe(h2);
    });

    it('differs for different salts', () => {
      const h1 = hashPassword(password, generateSalt());
      const h2 = hashPassword(password, generateSalt());
      expect(h1).not.toBe(h2);
    });
  });
});
