// src/key-management/types.ts
export type KeyType = 'ecdsa' | 'aes';

/**
 * JSON Web Key – fully compatible with the global `JsonWebKey`
 * that `crypto.subtle.exportKey('jwk', …)` returns.
 */
export interface JsonWebKey {
  kty?: string;
  use?: string;
  alg?: string;
  kid?: string;

  // EC
  crv?: string;
  x?: string;
  y?: string;
  d?: string;

  // AES
  k?: string;

  /** THIS LINE IS REQUIRED – allows ext, key_ops, etc. */
  [prop: string]: unknown;
}

/* ------------------------------------------------------------------ */
/*  Minimal Web Crypto types – no DOM lib needed                      */
/* ------------------------------------------------------------------ */
export type KeyUsage =
  | 'encrypt' | 'decrypt' | 'sign' | 'verify'
  | 'deriveKey' | 'deriveBits' | 'wrapKey' | 'unwrapKey';

export interface Algorithm {
  name: string;
}
export type AlgorithmIdentifier = Algorithm | string;

/** BufferSource = ArrayBuffer | TypedArray (Uint8Array, etc.) */
// export type BufferSource = ArrayBuffer | ArrayBufferView; // fix bugs

export interface CryptoKey {
  readonly type: 'public' | 'private' | 'secret';
  readonly extractable: boolean;
  readonly algorithm: AlgorithmIdentifier;
  readonly usages: KeyUsage[];
}
export interface CryptoKeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

/* ------------------------------------------------------------------ */
export interface KeyPair {
  publicKey: JsonWebKey;
  privateKey: JsonWebKey;
}
export interface StoredKey {
  id: string;
  type: KeyType;
  publicKey: JsonWebKey;
  createdAt: number;
}
export interface StoredKeyFull extends StoredKey {
  privateKey: JsonWebKey;
}
export interface KeyStorage {
  save(key: StoredKeyFull): Promise<void>;
  get(id: string): Promise<StoredKeyFull | null>;
  list(): Promise<StoredKey[]>;
  delete(id: string): Promise<void>;
}