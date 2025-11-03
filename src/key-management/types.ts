// src/key-management/types.ts
export type KeyType = 'ecdsa' | 'aes';

/**
 * Minimal subset of the standard JsonWebKey interface that we actually use.
 * The built-in global `JsonWebKey` exists in browsers/Node ≥18, but we
 * re-declare it here so the SDK works in **any** TS environment (even older
 * Node versions or when the lib.dom types are not included).
 */
export interface JsonWebKey {
  /** Key type – "EC" for ECDSA, "oct" for AES */
  kty?: string;

  /** Key usage – e.g. "sig" or "enc" */
  use?: string;

  /** Algorithm – e.g. "ES256", "A256GCM" */
  alg?: string;

  /** Key ID – optional but useful */
  kid?: string;

  /** ---- EC fields ---- */
  crv?: string;   // curve name, e.g. "P-256"
  x?: string;     // base64url-encoded X coordinate
  y?: string;     // base64url-encoded Y coordinate
  d?: string;     // base64url-encoded private value (private key only)

  /** ---- Octet (AES) fields ---- */
  k?: string;     // base64url-encoded raw key bytes

  /** Any extra fields (extensible) */
  [prop: string]: unknown;
}

/** Public + private pair returned from generation */
export interface KeyPair {
  publicKey: JsonWebKey;
  privateKey: JsonWebKey;
}

/** What we persist in storage (public part + metadata) */
export interface StoredKey {
  id: string;
  type: KeyType;
  publicKey: JsonWebKey;
  createdAt: number;
}

/** Full object that storage implementations receive */
export interface StoredKeyFull extends StoredKey {
  privateKey: JsonWebKey;
}

/** Contract that every storage adapter must implement */
export interface KeyStorage {
  save(key: StoredKeyFull): Promise<void>;
  get(id: string): Promise<StoredKeyFull | null>;
  list(): Promise<StoredKey[]>;
  delete(id: string): Promise<void>;
}