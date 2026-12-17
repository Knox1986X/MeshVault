// Data-schema versioning: validate, migrate, and fail closed on unknown data.
//
// Rules (enforced by tests):
//  - a document written by an OLDER build is migrated up to SCHEMA_VERSION;
//  - a document written by a NEWER build is refused with a clear message
//    (never partially interpreted — silent corruption is worse than an error);
//  - structurally damaged documents get their missing containers repaired
//    from defaults instead of crashing the app mid-unlock.

import type { VaultDoc } from './types.ts';
import { createDefaultVault } from './doc.ts';

/** Current data schema of this build. Bump when VaultDoc changes shape. */
export const SCHEMA_VERSION = 1;

export class VaultVersionError extends Error {
  readonly found: number;
  readonly supported: number;
  constructor(found: number, supported: number) {
    super(
      `This vault was saved by a newer version of VaultX (data schema v${found}, this build understands up to v${supported}). Update the app — do not downgrade — to open it.`,
    );
    this.name = 'VaultVersionError';
    this.found = found;
    this.supported = supported;
  }
}

export class VaultDataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultDataError';
  }
}

/** MIGRATIONS[n] upgrades a document from schema n to schema n + 1. */
type Migration = (doc: Record<string, unknown>) => void;
const MIGRATIONS: Record<number, Migration> = {
  // 1: (doc) => { ... }  // future v1 → v2
};

const ARRAY_KEYS = [
  'safes', 'items', 'customTypes', 'noteTemplates', 'notes',
  'folders', 'files', 'automation', 'savedSearches',
] as const;

/**
 * Validate + migrate a parsed vault document.
 * Throws VaultVersionError (newer data) or VaultDataError (not a document).
 */
export function loadVaultDoc(raw: unknown): VaultDoc {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new VaultDataError('Vault data is not an object — refusing to open it.');
  }
  const doc = raw as Record<string, unknown>;
  const v = doc.schemaVersion;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1) {
    throw new VaultDataError('Vault data has no valid schema version — refusing to open it.');
  }
  if (v > SCHEMA_VERSION) throw new VaultVersionError(v, SCHEMA_VERSION);

  for (let from = v; from < SCHEMA_VERSION; from++) {
    MIGRATIONS[from]?.(doc);
  }
  doc.schemaVersion = SCHEMA_VERSION;
  ensureDefaults(doc);
  return doc as unknown as VaultDoc;
}

/** Repair missing/incorrect top-level containers from a fresh default doc. */
function ensureDefaults(doc: Record<string, unknown>): void {
  const fresh = createDefaultVault() as unknown as Record<string, unknown>;
  for (const key of ARRAY_KEYS) {
    if (!Array.isArray(doc[key])) doc[key] = Array.isArray(fresh[key]) ? [...(fresh[key] as unknown[])] : [];
  }
  if (typeof doc.ai !== 'object' || doc.ai === null || Array.isArray(doc.ai)) doc.ai = fresh.ai;
  if (typeof doc.rev !== 'number' || !Number.isInteger(doc.rev) || doc.rev < 0) doc.rev = 0;
  if (typeof doc.updatedAt !== 'string') doc.updatedAt = fresh.updatedAt;
}
