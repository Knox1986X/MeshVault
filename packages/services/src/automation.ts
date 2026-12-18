// Automation engine: IF trigger+conditions THEN actions.
// The engine is pure: it returns Effect descriptors; the host executes them.

import type { AutomationRule, AutomationCondition, AutomationAction, TriggerType } from '@vaultx/vault';

export interface AutomationPayload {
  kind?: 'item' | 'file' | 'note';
  type?: string;
  title?: string;
  tags?: string[];
  safe?: string;
  mime?: string;
  size?: number;
  strength?: number;
}

export interface AutomationEvent {
  trigger: TriggerType;
  at: string;
  payload?: AutomationPayload;
}

export interface Effect {
  ruleId: string;
  ruleName: string;
  action: AutomationAction;
  status: 'ok' | 'error';
  message?: string;
  at: string;
}

export function matchCondition(payload: AutomationPayload | undefined, c: AutomationCondition): boolean {
  if (!payload) return false;
  const actual =
    c.field === 'type' ? payload.type ?? ''
    : c.field === 'title' ? payload.title ?? ''
    : c.field === 'tag' ? (payload.tags ?? []).join(' ')
    : c.field === 'safe' ? payload.safe ?? ''
    : c.field === 'mime' ? payload.mime ?? ''
    : c.field === 'size' ? String(payload.size ?? -1)
    : c.field === 'strength' ? String(payload.strength ?? -1)
    : '';
  const numActual = c.field === 'size' || c.field === 'strength' ? Number(actual) : NaN;
  const numValue = Number(c.value);
  switch (c.op) {
    case 'eq':
      return c.field === 'tag' ? (payload.tags ?? []).includes(c.value) : actual === c.value;
    case 'neq':
      return actual !== c.value;
    case 'contains':
      return actual.toLowerCase().includes(c.value.toLowerCase());
    case 'gt':
      return !Number.isNaN(numActual) && !Number.isNaN(numValue) && numActual > numValue;
    case 'lt':
      return !Number.isNaN(numActual) && !Number.isNaN(numValue) && numActual < numValue;
    default:
      return false;
  }
}

export function ruleMatches(rule: AutomationRule, event: AutomationEvent): boolean {
  if (!rule.enabled) return false;
  if (rule.trigger !== event.trigger) return false;
  return rule.conditions.every((c) => matchCondition(event.payload, c));
}

/**
 * Run all enabled rules for an event and return the actions to execute.
 * Host executes effects and calls `recordExecution` to log outcomes.
 */
export function planEffects(rules: AutomationRule[], event: AutomationEvent): { rule: AutomationRule; action: AutomationAction }[] {
  const out: { rule: AutomationRule; action: AutomationAction }[] = [];
  for (const rule of rules) {
    if (ruleMatches(rule, event)) {
      for (const action of rule.actions) out.push({ rule, action });
    }
  }
  return out;
}

export interface ExecutionLogEntry {
  at: string;
  ruleId: string;
  ruleName: string;
  actionType: string;
  status: 'ok' | 'error';
  message?: string;
  trigger: TriggerType;
}

/** Helper to wrap executor results into a log entry. */
export function logEntry(event: AutomationEvent, rule: AutomationRule, action: AutomationAction, status: 'ok' | 'error', message?: string): ExecutionLogEntry {
  return {
    at: new Date().toISOString(),
    ruleId: rule.id,
    ruleName: rule.name,
    actionType: action.type,
    status,
    message,
    trigger: event.trigger,
  };
}

/** Built-in starter rules (documented examples from the product brief §8). */
export function starterRules(now = new Date().toISOString()): AutomationRule[] {
  return [
    {
      id: 'rule_photo_to_photos',
      name: 'New image → mark for Photos gallery',
      enabled: true,
      trigger: 'file.uploaded',
      conditions: [{ field: 'mime', op: 'contains', value: 'image/' }],
      actions: [{ type: 'addTag', params: { tag: 'photo' } }, { type: 'suggestFolder', params: { folder: 'Photos' } }],
      createdAt: now,
    },
    {
      id: 'rule_pdf_category',
      name: 'New PDF → suggest Documents category',
      enabled: true,
      trigger: 'file.uploaded',
      conditions: [{ field: 'mime', op: 'eq', value: 'application/pdf' }],
      actions: [{ type: 'requestCategory', params: { category: 'Documents' } }],
      createdAt: now,
    },
    {
      id: 'rule_tagged_backup',
      name: 'Tagged "backup" → create encrypted backup',
      enabled: true,
      trigger: 'tag.added',
      conditions: [{ field: 'tag', op: 'eq', value: 'backup' }],
      actions: [{ type: 'createBackup', params: { copies: '2' } }],
      createdAt: now,
    },
    {
      id: 'rule_api_key_hint',
      name: 'Item with API-key content → offer Password Manager save',
      enabled: true,
      trigger: 'item.created',
      conditions: [{ field: 'type', op: 'eq', value: 'api_key' }],
      actions: [{ type: 'notify', params: { message: 'Store this key in the AI Vault for rotation reminders' } }],
      createdAt: now,
    },
    {
      id: 'rule_weak_audit',
      name: 'Weak password detected → offer audit',
      enabled: true,
      trigger: 'item.created',
      conditions: [{ field: 'strength', op: 'lt', value: '40' }],
      actions: [{ type: 'runAudit', params: {} }],
      createdAt: now,
    },
    {
      id: 'rule_low_space',
      name: 'Storage running low → notify',
      enabled: true,
      trigger: 'schedule.daily',
      conditions: [{ field: 'size', op: 'gt', value: '0' }],
      actions: [{ type: 'notify', params: { message: 'Check storage health' } }],
      createdAt: now,
    },
  ];
}
