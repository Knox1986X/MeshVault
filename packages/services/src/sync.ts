// 3-way merge for envelope sync: never silently lose data.
// Rules (docs/02-architecture.md §5): tombstones propagate; concurrent edits →
// newer edit becomes primary and the older edit is preserved as a conflict copy.

export interface Syncable {
  id: string;
  rev: number;
  updatedAt: string;
  deletedAt?: string;
}

export interface MergeConflict<T extends Syncable> {
  id: string;
  primary: T;
  /** the losing edit, flagged for side-by-side review */
  conflictCopy: T;
  side: 'local' | 'remote';
}

export interface MergeResult<T extends Syncable> {
  merged: T[];
  conflicts: MergeConflict<T>[];
}

function changed(a: T0 | undefined, b: T0 | undefined): boolean {
  return JSON.stringify(a) !== JSON.stringify(b);
}
type T0 = Syncable;

/**
 * Merge base (last common state), local, and remote item lists by id.
 * All three are arrays of entities keyed by id; entities absent from a side are
 * treated as "not present" (never as deletion — deletions are explicit tombstones).
 */
export function merge3<T extends Syncable>(base: T[], local: T[], remote: T[]): MergeResult<T> {
  const baseMap = new Map(base.map((x) => [x.id, x]));
  const localMap = new Map(local.map((x) => [x.id, x]));
  const remoteMap = new Map(remote.map((x) => [x.id, x]));
  const ids = new Set([...baseMap.keys(), ...localMap.keys(), ...remoteMap.keys()]);

  const merged: T[] = [];
  const conflicts: MergeConflict<T>[] = [];

  for (const id of ids) {
    const b = baseMap.get(id);
    const l = localMap.get(id);
    const r = remoteMap.get(id);

    // additions
    if (!b && l && !r) { merged.push(l); continue; }
    if (!b && !l && r) { merged.push(r); continue; }
    if (!b && l && r) {
      if (JSON.stringify(l) === JSON.stringify(r)) { merged.push(l); continue; }
      // both added independently → newer wins primary, older preserved as copy
      pickNewer(l, r, conflicts, merged, 'local');
      continue;
    }

    // deletion tombstone propagation (base existed)
    if (b) {
      const lGone = !l || !!l.deletedAt;
      const rGone = !r || !!r.deletedAt;
      const lLive = l && !l.deletedAt;
      const rLive = r && !r.deletedAt;

      if (lGone && rGone) {
        // both deleted (or vanished) → keep tombstone if we have one
        merged.push(l ?? r ?? b);
        continue;
      }
      if (lGone && rLive) {
        // local deleted, remote edited → edit preserved + conflict copy flagged
        if (changed(b, r)) {
          conflicts.push({ id, primary: r, conflictCopy: withTitle(l ?? b, 'deleted locally'), side: 'local' });
          merged.push(r);
        } else {
          merged.push(l ?? r!); // deletion propagates (tombstone)
        }
        continue;
      }
      if (rGone && lLive) {
        if (changed(b, l)) {
          conflicts.push({ id, primary: l, conflictCopy: withTitle(r ?? b, 'deleted remotely'), side: 'remote' });
          merged.push(l);
        } else {
          merged.push(r ?? l);
        }
        continue;
      }

      // both live
      const localChanged = changed(b, l);
      const remoteChanged = changed(b, r);
      if (!localChanged && !remoteChanged) { merged.push(l!); continue; }
      if (localChanged && !remoteChanged) { merged.push(l!); continue; }
      if (!localChanged && remoteChanged) { merged.push(r!); continue; }

      // both changed differently → newer primary + conflict copy
      if (JSON.stringify(l) === JSON.stringify(r)) { merged.push(l!); continue; }
      pickNewer(l!, r!, conflicts, merged, 'local');
      continue;
    }

    // unreachable: b missing handled above
  }

  // stable order: by updatedAt then id
  merged.sort((a, b2) => a.updatedAt.localeCompare(b2.updatedAt) || a.id.localeCompare(b2.id));
  return { merged, conflicts };
}

function pickNewer<T extends Syncable>(
  l: T,
  r: T,
  conflicts: MergeConflict<T>[],
  merged: T[],
  side: 'local' | 'remote',
): void {
  const localNewer = l.updatedAt >= r.updatedAt;
  const primary = localNewer ? l : r;
  const copy = localNewer ? r : l;
  conflicts.push({ id: l.id, primary, conflictCopy: copy, side: localNewer ? 'remote' : 'local' });
  merged.push(primary);
}

function withTitle<T extends Syncable>(entity: T, suffix: string): T {
  const clone = { ...entity } as T & { title?: string };
  if (typeof clone.title === 'string') clone.title = `${clone.title} (${suffix} conflict)`;
  return clone as T;
}

/** Apply a resolved conflict: keep primary or swap. */
export function resolveConflict<T extends Syncable>(result: MergeResult<T>, id: string, keep: 'primary' | 'copy'): MergeResult<T> {
  const idx = result.conflicts.findIndex((c) => c.id === id);
  if (idx < 0) return result;
  const c = result.conflicts[idx];
  const chosen = keep === 'primary' ? c.primary : c.conflictCopy;
  const merged = result.merged.map((m) => (m.id === id ? chosen : m));
  const conflicts = result.conflicts.filter((x) => x.id !== id);
  return { merged, conflicts };
}
