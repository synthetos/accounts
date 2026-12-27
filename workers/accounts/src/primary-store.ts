import type { DatabaseSession, IdentityDatabase, Statement } from './store.ts';

/** A fresh session per store, starting with a primary read. */
export abstract class PrimaryStore {
  protected readonly db: DatabaseSession;

  constructor(database: IdentityDatabase) {
    this.db = database.withSession('first-primary');
  }

  protected q(sql: string, ...args: (string | number | null)[]): Statement {
    return this.db.prepare(sql).bind(...args);
  }
}
