import type { DatabaseSync } from 'node:sqlite';

const txDepthMap = new WeakMap<DatabaseSync, number>();
let savepointSeq = 0;

/**
 * Runs `fn` atomically inside a SQLite write transaction (`BEGIN IMMEDIATE`).
 * Nested invocations use `SAVEPOINT` so composed service helpers remain atomic
 * without failing with "cannot start a transaction within a transaction".
 */
export function withWriteTransaction<T>(db: DatabaseSync, fn: () => T): T {
  const currentDepth = txDepthMap.get(db) ?? 0;
  if (currentDepth === 0) {
    db.exec('BEGIN IMMEDIATE;');
    txDepthMap.set(db, 1);
    try {
      const result = fn();
      db.exec('COMMIT;');
      return result;
    } catch (error) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure when SQLite already aborted the transaction.
      }
      throw error;
    } finally {
      txDepthMap.delete(db);
    }
  }

  savepointSeq += 1;
  const spName = `aegislab_sp_${savepointSeq}`;
  db.exec(`SAVEPOINT ${spName};`);
  txDepthMap.set(db, currentDepth + 1);
  try {
    const result = fn();
    db.exec(`RELEASE SAVEPOINT ${spName};`);
    return result;
  } catch (error) {
    try {
      db.exec(`ROLLBACK TO SAVEPOINT ${spName};`);
    } catch {
      // Ignore secondary savepoint rollback error.
    }
    try {
      db.exec(`RELEASE SAVEPOINT ${spName};`);
    } catch {
      // Ignore secondary savepoint release error.
    }
    throw error;
  } finally {
    txDepthMap.set(db, currentDepth);
  }
}

/**
 * Runs `fn` inside a consistent deferred SQLite read snapshot so multiple
 * SELECT queries (e.g. COUNT + keyset page) observe the same database state.
 */
export function withReadTransaction<T>(db: DatabaseSync, fn: () => T): T {
  const currentDepth = txDepthMap.get(db) ?? 0;
  if (currentDepth > 0) {
    return fn();
  }
  db.exec('BEGIN;');
  txDepthMap.set(db, 1);
  try {
    const result = fn();
    db.exec('COMMIT;');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Ignore rollback error if transaction is already closed.
    }
    throw error;
  } finally {
    txDepthMap.delete(db);
  }
}
