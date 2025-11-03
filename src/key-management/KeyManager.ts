// src/key-management/KeyManager.ts
import type { KeyType, KeyPair, StoredKeyFull, KeyStorage, StoredKey, JsonWebKey } from './types';
import { InMemoryStorage } from './storage/InMemoryStorage';
import { validateJWK, JWKValidationError } from './jwk-validator';

export class KeyManager {
  private storage: KeyStorage;

  constructor(storage?: KeyStorage) {
    this.storage = storage ?? new InMemoryStorage();
  }

  /**
   * Generate a new key pair
   */
  async generateKeyPair(
    type: KeyType = 'ecdsa',
    id?: string
  ): Promise<string> {
    const algorithm =
      type === 'ecdsa'
        ? { name: 'ECDSA', namedCurve: 'P-256' }
        : { name: 'AES-GCM', length: 256 };

    const raw = await crypto.subtle.generateKey(
      algorithm,
      true,
      type === 'ecdsa' ? ['sign', 'verify'] : ['encrypt', 'decrypt']
    );

    const { publicKey, privateKey } = await this.subtleToKeyPair(raw, type);

    const keyId = id ?? this.generateId();

    const stored: StoredKeyFull = {
      id: keyId,
      type,
      publicKey,
      privateKey,
      createdAt: Date.now(),
    };

    await this.storage.save(stored);
    return keyId;
  }

  /**
   * Sign data using private key
   */
  async sign(keyId: string, data: string | Uint8Array): Promise<string> {
    const key = await this.storage.get(keyId);
    if (!key || key.type !== 'ecdsa') throw new Error('ECDSA key required for signing');

    const privateKey = await crypto.subtle.importKey(
      'jwk',
      key.privateKey,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );

    const encoder = new TextEncoder();
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      typeof data === 'string' ? encoder.encode(data) : data
    );

    return Buffer.from(signature).toString('hex');
  }

  /**
   * Verify signature
   */
  async verify(
    keyId: string,
    data: string | Uint8Array,
    signatureHex: string
  ): Promise<boolean> {
    const key = await this.getPublicKey(keyId);
    if (!key || key.type !== 'ecdsa') return false;

    const publicKey = await crypto.subtle.importKey(
      'jwk',
      key.publicKey,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );

    const encoder = new TextEncoder();
    const signature = Buffer.from(signatureHex, 'hex');

    return crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      signature,
      typeof data === 'string' ? encoder.encode(data) : data
    );
  }

  /**
   * Encrypt data with AES key
   */
  async encrypt(keyId: string, plaintext: string): Promise<string> {
    const key = await this.storage.get(keyId);
    if (!key || key.type !== 'aes') throw new Error('AES key required');

    const aesKey = await crypto.subtle.importKey(
      'jwk',
      key.privateKey,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = encoder.encode(plaintext);

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      data
    );

    const result = new Uint8Array(iv.byteLength + ciphertext.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(ciphertext), iv.byteLength);

    return Buffer.from(result).toString('hex');
  }

  /**
   * Decrypt data
   */
  async decrypt(keyId: string, encryptedHex: string): Promise<string> {
    const key = await this.storage.get(keyId);
    if (!key || key.type !== 'aes') throw new Error('AES key required');

    const aesKey = await crypto.subtle.importKey(
      'jwk',
      key.privateKey,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    const data = Buffer.from(encryptedHex, 'hex');
    const iv = data.slice(0, 12);
    const ciphertext = data.slice(12);

    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext
    );

    return new TextDecoder().decode(plaintext);
  }

  /**
   * Export public key
   */
  async exportPublicKey(keyId: string): Promise<JsonWebKey> {
    const key = await this.getPublicKey(keyId);
    if (!key) throw new Error('Key not found');
    return key.publicKey;
  }

  /**
   * List all keys (public only)
   */
  async listKeys(): Promise<StoredKey[]> {
    return this.storage.list();
  }

  /**
   * Delete key
   */
  async deleteKey(keyId: string): Promise<void> {
    await this.storage.delete(keyId);
  }

  // --- Private helpers ---
  private async getPublicKey(keyId: string): Promise<(StoredKey & { publicKey: JsonWebKey }) | null> {
    const key = await this.storage.get(keyId);
    if (!key) return null;
    const { privateKey, ...publicPart } = key;
    return publicPart as StoredKey & { publicKey: JsonWebKey };
  }

  private generateId(): string {
    return 'key_' + Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('hex');
  }

  private isCryptoKeyPair(key: CryptoKey | CryptoKeyPair): key is CryptoKeyPair {
    return (key as CryptoKeyPair).publicKey !== undefined;
  }

  private async subtleToKeyPair(
    raw: CryptoKey | CryptoKeyPair,
    type: KeyType
  ): Promise<KeyPair> {
    // ----- ECDSA -----
    if (type === 'ecdsa') {
      if (!this.isCryptoKeyPair(raw)) {
        throw new Error('generateKey returned a single CryptoKey for ECDSA – this should never happen');
      }

      const { publicKey, privateKey } = raw; // <-- now TS knows they exist

      const [pubJwk, privJwk] = await Promise.all([
        crypto.subtle.exportKey('jwk', publicKey),
        crypto.subtle.exportKey('jwk', privateKey),
      ]);

      // Add alg if missing
      pubJwk.alg = pubJwk.alg ?? 'ES256';
      privJwk.alg = privJwk.alg ?? 'ES256';

      validateJWK(pubJwk, 'ecdsa', false);
      validateJWK(privJwk, 'ecdsa', true);

      return { publicKey: pubJwk, privateKey: privJwk };
    }

    // ----- AES -----
    if (type === 'aes') {
      const aesKey = raw as CryptoKey; // single key
      const jwk = await crypto.subtle.exportKey('jwk', aesKey);
      validateJWK(jwk, 'aes', true);
      return { publicKey: jwk, privateKey: jwk };
    }

    throw new Error(`Unsupported key type: ${type}`);
  }
}
