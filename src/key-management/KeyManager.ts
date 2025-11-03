// src/key-management/KeyManager.ts
import { InMemoryStorage } from './storage/InMemoryStorage';
import type {
  KeyStorage,
  KeyType,
  JsonWebKey,
  KeyPair,
  CryptoKeyPair,
  CryptoKey,
  StoredKeyFull,
  StoredKey,
  BufferSource,
} from './types';
import { validateJWK } from './jwk-validator';

export class KeyManager {
  private storage: KeyStorage;

  constructor(storage?: KeyStorage) {
    this.storage = storage ?? new InMemoryStorage();
  }

  /**
  * Generate a new key pair
  * @example
  * Basic usage:
  * ```ts
  * const ecdsaKeyId = await km.generateKeyPair('ecdsa');
  * ```
  **/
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
      this.toBufferSource(data)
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
      this.toBufferSource(data)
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

  private isCryptoKeyPair(
    key: globalThis.CryptoKey | globalThis.CryptoKeyPair
  ): key is globalThis.CryptoKeyPair {
    return (key as globalThis.CryptoKeyPair).publicKey !== undefined;
  }

  private async subtleToKeyPair(
    raw: globalThis.CryptoKey | globalThis.CryptoKeyPair,
    type: KeyType
  ): Promise<KeyPair> {
    // ---------- ECDSA ----------
    if (type === 'ecdsa') {
      if (!this.isCryptoKeyPair(raw)) {
        throw new Error('ECDSA generateKey must return a CryptoKeyPair');
      }
      const { publicKey, privateKey } = raw;

      const [pubJwk, privJwk] = await Promise.all([
        crypto.subtle.exportKey('jwk', publicKey as unknown as globalThis.CryptoKey),
        crypto.subtle.exportKey('jwk', privateKey as unknown as globalThis.CryptoKey),
      ]);

      // CAST TO OUR TYPE (the only place we need it)
      const pub = pubJwk as JsonWebKey;
      const priv = privJwk as JsonWebKey;

      validateJWK(pub, 'ecdsa', false);
      validateJWK(priv, 'ecdsa', true);

      return { publicKey: pub, privateKey: priv };
    }

    // ---------- AES ----------
    const jwk = (await crypto.subtle.exportKey('jwk', raw as unknown as globalThis.CryptoKey)) as unknown as JsonWebKey;
    validateJWK(jwk, 'aes', true);
    return { publicKey: jwk, privateKey: jwk };
  }

  private encoder = new TextEncoder();

  /* sign / verify – accept BufferSource */
  private toBufferSource(data: string | Uint8Array): BufferSource {
    return typeof data === 'string' ? this.encoder.encode(data) : data;
  }
}
