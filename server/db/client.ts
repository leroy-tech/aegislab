import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface DatabaseConnection {
  db: DatabaseSync;
  dbPath: string;
  close: () => void;
}

export function openSqliteDatabase(dbPath: string): DatabaseConnection {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(path.resolve(dbPath));
    mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }

  return {
    db,
    dbPath,
    close: () => {
      db.close();
    },
  };
}

export function listUserTables(db: DatabaseSync): string[] {
  const rows = db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    )
    .all() as Array<{ name: string }>;
  return rows.map((row) => row.name);
}
