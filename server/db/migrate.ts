import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

export interface MigrationResult {
  appliedVersions: string[];
  totalApplied: number;
  checksumsVerified: number;
}

export function computeSha256(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

export function runMigrations(
  db: DatabaseSync,
  migrationsDir = path.resolve(process.cwd(), 'server/db/migrations'),
): MigrationResult {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      checksum_sha256 TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const files = readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort((a, b) => a.localeCompare(b));

  const existingRows = db
    .prepare('SELECT version, name, checksum_sha256 FROM schema_migrations')
    .all() as Array<{ version: string; name: string; checksum_sha256: string }>;

  const appliedMap = new Map(existingRows.map((row) => [row.version, row]));
  const appliedVersions: string[] = [];
  let checksumsVerified = 0;

  for (const filename of files) {
    const version = filename.split('_')[0];
    const fullPath = path.join(migrationsDir, filename);
    const sql = readFileSync(fullPath, 'utf8');
    const checksum = computeSha256(sql);

    const previous = appliedMap.get(version);
    if (previous) {
      if (previous.checksum_sha256 !== checksum) {
        throw new Error(
          `Migration checksum mismatch for ${filename} (version ${version}). Refusing to proceed.`,
        );
      }
      checksumsVerified += 1;
      continue;
    }

    const fkRow = db.prepare('PRAGMA foreign_keys;').get() as { foreign_keys: number } | undefined;
    const fkWasEnabled = fkRow ? Number(fkRow.foreign_keys) === 1 : true;
    if (fkWasEnabled) {
      db.exec('PRAGMA foreign_keys = OFF;');
    }
    db.exec('BEGIN IMMEDIATE;');
    try {
      db.exec(sql);
      const fkViolations = db.prepare('PRAGMA foreign_key_check;').all() as Array<Record<string, unknown>>;
      if (fkViolations.length > 0) {
        throw new Error(
          `Foreign key check failed after ${filename}: ${fkViolations.length} violation(s).`,
        );
      }
      db.prepare(
        'INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)',
      ).run(version, filename, checksum, new Date().toISOString());
      db.exec('COMMIT;');
      appliedVersions.push(version);
    } catch (error) {
      db.exec('ROLLBACK;');
      throw error;
    } finally {
      if (fkWasEnabled) {
        db.exec('PRAGMA foreign_keys = ON;');
      }
    }
  }

  const totalRow = db
    .prepare('SELECT COUNT(*) AS count FROM schema_migrations')
    .get() as { count: number };

  return {
    appliedVersions,
    totalApplied: totalRow.count,
    checksumsVerified,
  };
}
