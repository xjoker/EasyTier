/**
 * Runtime-agnostic KV storage interface implemented by:
 * - Cloudflare Workers KVNamespace (KvStorage)
 * - Node.js / Docker local filesystem (FileStorage in file-storage.ts)
 * - In-memory Map for unit tests (MemoryStorage)
 */
export interface StorageAdapter {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(prefix: string): Promise<string[]>;
}

export interface KvNamespaceLike {
  get(key: string, type?: "text"): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
}

export class KvStorage implements StorageAdapter {
  constructor(private readonly kv: KvNamespaceLike) {}

  async get(key: string): Promise<string | null> {
    return this.kv.get(key, "text");
  }

  async put(key: string, value: string): Promise<void> {
    await this.kv.put(key, value);
  }

  async delete(key: string): Promise<void> {
    await this.kv.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    const res = await this.kv.list({ prefix });
    return res.keys.map((k) => k.name);
  }
}

export class MemoryStorage implements StorageAdapter {
  public readonly map = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.map.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.map.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    const out: string[] = [];
    for (const k of this.map.keys()) {
      if (k.startsWith(prefix)) {
        out.push(k);
      }
    }
    return out.sort();
  }
}
