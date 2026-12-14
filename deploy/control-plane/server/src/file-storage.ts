import { mkdir, readFile, readdir, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { StorageAdapter } from "./storage.js";

function sanitizeKeyToRelPath(key: string): string {
  return (
    key
      .split("/")
      .map((seg) => seg.replace(/[^a-zA-Z0-9._:-]/g, "_"))
      .join("/") + ".json"
  );
}

export class FileStorage implements StorageAdapter {
  constructor(private readonly baseDir: string) {}

  private resolvePath(key: string): string {
    return join(this.baseDir, sanitizeKeyToRelPath(key));
  }

  async get(key: string): Promise<string | null> {
    try {
      return await readFile(this.resolvePath(key), "utf8");
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        return null;
      }
      throw err;
    }
  }

  async put(key: string, value: string): Promise<void> {
    const filePath = this.resolvePath(key);
    await mkdir(dirname(filePath), { recursive: true });
    await writeFile(filePath, value, { encoding: "utf8", mode: 0o600 });
  }

  async delete(key: string): Promise<void> {
    try {
      await unlink(this.resolvePath(key));
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
    }
  }

  async list(prefix: string): Promise<string[]> {
    const out: string[] = [];
    async function walk(dir: string, relBase: string): Promise<void> {
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch (err: unknown) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          return;
        }
        throw err;
      }
      for (const entry of entries) {
        const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          await walk(join(dir, entry.name), rel);
        } else if (entry.name.endsWith(".json")) {
          const key = rel.slice(0, -5);
          if (key.startsWith(prefix)) {
            out.push(key);
          }
        }
      }
    }
    await walk(this.baseDir, "");
    return out.sort();
  }
}
