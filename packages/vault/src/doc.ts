// Vault document construction & low-level helpers.

import type { VaultDoc, Safe, CustomType, NoteTemplate, AiDoc } from './types.ts';

let counter = 0;
/** Unique id: time + randomness (no dependency on crypto for doc-internal ids). */
export function uid(prefix = 'id'): string {
  const rand = globalThis.crypto.getRandomValues(new Uint32Array(2));
  counter = (counter + 1) % 4096;
  return `${prefix}_${Date.now().toString(36)}${rand[0].toString(36)}${rand[1].toString(36)}${counter.toString(36)}`;
}

export const DEFAULT_SAFE_COLORS = ['#6366f1', '#0ea5e9', '#10b981', '#f59e0b', '#ef4444', '#a855f7'];

export function defaultSafes(): Safe[] {
  const names: Array<[string, string, string]> = [
    ['Personal', '#6366f1', '🏠'],
    ['Work', '#0ea5e9', '💼'],
    ['AI', '#a855f7', '🤖'],
    ['Finance', '#10b981', '💳'],
    ['Projects', '#f59e0b', '📁'],
  ];
  return names.map(([name, color, icon], i) => ({ id: `safe_${name.toLowerCase()}`, name, color, icon }));
}

export function defaultCustomTypes(): CustomType[] {
  return [
    { id: 'ct_database', name: 'Database', fields: [
      { label: 'Host', type: 'text' }, { label: 'Port', type: 'text' },
      { label: 'Database', type: 'text' }, { label: 'Username', type: 'username' },
      { label: 'Password', type: 'password' }, { label: 'Connection string', type: 'secret' },
    ]},
    { id: 'ct_server', name: 'Server', fields: [
      { label: 'Hostname', type: 'text' }, { label: 'IP', type: 'text' },
      { label: 'SSH user', type: 'username' }, { label: 'SSH key', type: 'secret' },
      { label: 'Port', type: 'text' },
    ]},
    { id: 'ct_subscription', name: 'Subscription', fields: [
      { label: 'Plan', type: 'text' }, { label: 'Price', type: 'text' },
      { label: 'Renewal date', type: 'date' }, { label: 'URL', type: 'url' },
      { label: 'Account email', type: 'email' },
    ]},
  ];
}

export function defaultNoteTemplates(): NoteTemplate[] {
  return [
    { id: 'nt_meeting', name: 'Meeting notes', body: '# {{title}}\n\n**Date:** \n**Attendees:**\n\n## Agenda\n- \n\n## Notes\n- \n\n## Action items\n- [ ] \n' },
    { id: 'nt_decision', name: 'Decision record', body: '# {{title}}\n\n## Context\n\n## Decision\n\n## Consequences\n' },
    { id: 'nt_runbook', name: 'Runbook', body: '# {{title}}\n\n## Purpose\n\n## Steps\n1. \n\n## Rollback\n' },
  ];
}

export function defaultAi(): AiDoc {
  return { providers: [], prompts: [], profiles: [], models: [], keyRotation: [] };
}

export function createDefaultVault(now = new Date().toISOString()): VaultDoc {
  return {
    schemaVersion: 1,
    rev: 1,
    updatedAt: now,
    safes: defaultSafes(),
    items: [],
    customTypes: defaultCustomTypes(),
    noteTemplates: defaultNoteTemplates(),
    notes: [],
    folders: [{ id: 'root', parentId: null, name: 'My Vault', color: '#6366f1', kind: 'folder' }],
    files: [],
    ai: defaultAi(),
    automation: [],
    savedSearches: [],
  };
}

/** Bump doc revision; returns a NEW doc (shallow) with updated metadata. */
export function touch(doc: VaultDoc, now = new Date().toISOString()): VaultDoc {
  return { ...doc, rev: doc.rev + 1, updatedAt: now };
}
