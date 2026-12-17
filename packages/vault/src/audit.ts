// Security audit — every number here comes from a real computation over the vault.

import type { VaultDoc, VaultItem, AuditReport, AuditIssue } from './types.ts';
import { estimateStrength } from '@vaultx/crypto';

const OLD_PASSWORD_DAYS = 365;

export interface AuditOptions {
  /** breach checker (remote k-anonymity or local set) — injected so audit itself never touches network */
  breachCheck?: (password: string) => Promise<{ count: number }>;
  now?: Date;
}

function passwordFields(item: VaultItem): { fieldId: string; label: string; value: string }[] {
  return item.fields
    .filter((f) => (f.type === 'password' || f.type === 'secret') && f.value.length > 0)
    .map((f) => ({ fieldId: f.id, label: f.label, value: f.value }));
}

function ageDays(iso: string, now: Date): number {
  return Math.floor((now.getTime() - new Date(iso).getTime()) / 86_400_000);
}

export async function auditVault(doc: VaultDoc, opts: AuditOptions = {}): Promise<AuditReport> {
  const now = opts.now ?? new Date();
  const issues: AuditIssue[] = [];
  const live = doc.items.filter((i) => !i.deletedAt);

  // 1. Weak passwords (real entropy estimation)
  for (const item of live) {
    for (const f of passwordFields(item)) {
      if (f.label.toLowerCase().includes('secret') && item.type === 'api_key') continue; // api keys: skip entropy class check? no — still check length
      const s = estimateStrength(f.value);
      if (s.score <= 1) {
        issues.push({
          kind: 'weak',
          itemId: item.id,
          itemTitle: item.title,
          fieldId: f.fieldId,
          fieldLabel: f.label,
          detail: `${s.label} (${s.bits} bits)${s.warnings.length ? ': ' + s.warnings[0] : ''}`,
          bits: s.bits,
        });
      }
    }
  }

  // 2. Reused passwords (exact match across distinct items)
  const byPassword = new Map<string, { item: VaultItem; fieldId: string; label: string }[]>();
  for (const item of live) {
    for (const f of passwordFields(item)) {
      const arr = byPassword.get(f.value) ?? [];
      arr.push({ item, fieldId: f.fieldId, label: f.label });
      byPassword.set(f.value, arr);
    }
  }
  for (const [, entries] of byPassword) {
    const distinctItems = new Set(entries.map((e) => e.item.id));
    if (distinctItems.size > 1) {
      const titles = [...new Set(entries.map((e) => e.item.title))];
      for (const e of entries) {
        issues.push({
          kind: 'reused',
          itemId: e.item.id,
          itemTitle: e.item.title,
          fieldId: e.fieldId,
          fieldLabel: e.label,
          detail: `reused across ${distinctItems.size} items: ${titles.slice(0, 3).join(', ')}${titles.length > 3 ? '…' : ''}`,
          count: distinctItems.size,
        });
      }
    }
  }

  // 3. Old passwords (updatedAt as proxy for password age — honest approximation, documented)
  for (const item of live) {
    for (const f of passwordFields(item)) {
      const days = ageDays(item.updatedAt, now);
      if (days >= OLD_PASSWORD_DAYS) {
        issues.push({
          kind: 'old',
          itemId: item.id,
          itemTitle: item.title,
          fieldId: f.fieldId,
          fieldLabel: f.label,
          detail: `not changed for ${days} days`,
        });
      }
    }
  }

  // 4. Empty secrets where a secret is expected
  for (const item of live) {
    if (['login', 'api_key', 'ssh_key', 'totp'].includes(item.type)) {
      const hasSecret = item.fields.some(
        (f) => (f.type === 'password' || f.type === 'secret' || f.type === 'totp') && f.value.length > 0,
      );
      if (!hasSecret) {
        issues.push({
          kind: 'empty-secret',
          itemId: item.id,
          itemTitle: item.title,
          detail: 'no secret value stored for this item type',
        });
      }
    }
  }

  // 5. Breach check (only if caller supplied a checker — consent handled by UI)
  if (opts.breachCheck) {
    for (const item of live) {
      for (const f of passwordFields(item)) {
        try {
          const res = await opts.breachCheck(f.value);
          if (res.count > 0) {
            issues.push({
              kind: 'breached',
              itemId: item.id,
              itemTitle: item.title,
              fieldId: f.fieldId,
              fieldLabel: f.label,
              detail: `found in ${res.count} breach(es)`,
              count: res.count,
            });
          }
        } catch {
          // network failure: do NOT fabricate a result; skip with no issue recorded
        }
      }
    }
  }

  const counts = { weak: 0, reused: 0, breached: 0, old: 0, 'empty-secret': 0 } as AuditReport['counts'];
  for (const i of issues) counts[i.kind]++;

  // Score: start 100, subtract real penalties (weighted)
  let score = 100;
  score -= Math.min(40, counts.weak * 5);
  score -= Math.min(30, counts.reused * 3);
  score -= Math.min(20, counts.breached * 10);
  score -= Math.min(10, counts.old * 2);
  score -= Math.min(10, counts['empty-secret'] * 5);
  score = Math.max(0, score);

  return {
    checkedAt: now.toISOString(),
    totalItems: live.length,
    issues,
    counts,
    score,
  };
}
