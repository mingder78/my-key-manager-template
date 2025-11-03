// src/key-management/storage/InMemoryStorage.ts
import type { KeyStorage, StoredKey, JsonWebKey } from '../types';

export class InMemoryStorage implements KeyStorage {
  private store: Map<string, StoredKey & { privateKey: JsonWebKey }> = new Map();

  async save(key: StoredKey & { privateKey: JsonWebKey }): Promise<void> {
    this.store.set(key.id, { ...key });
  }

  async get(id: string): Promise<(StoredKey & { privateKey: JsonWebKey }) | null> {
    return this.store.get(id) ?? null;
  }

  async list(): Promise<StoredKey[]> {
    return Array.from(this.store.values()).map(({ privateKey, ...rest }) => rest);
  }

  async delete(id: string): Promise<void> {
    this.store.delete(id);
  }
}
