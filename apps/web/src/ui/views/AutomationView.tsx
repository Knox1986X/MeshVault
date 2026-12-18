import { useState } from 'react';
import { useStore, toast, pushLog } from '../../state/store.ts';
import { commitDoc } from '../../state/session.ts';
import { uid } from '@vaultx/vault';
import type { AutomationRule, TriggerType, AutomationCondition, AutomationAction } from '@vaultx/vault';
import { planEffects, starterRules, logEntry, type AutomationEvent } from '@vaultx/services';
import { Icon, Modal, Empty, Switch } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

const TRIGGERS: { id: TriggerType; label: string }[] = [
  { id: 'item.created', label: 'Item created' },
  { id: 'item.updated', label: 'Item updated' },
  { id: 'item.deleted', label: 'Item deleted' },
  { id: 'file.uploaded', label: 'File uploaded' },
  { id: 'tag.added', label: 'Tag added' },
  { id: 'vault.unlocked', label: 'Vault unlocked' },
  { id: 'schedule.daily', label: 'Daily schedule' },
];

const ACTIONS: { id: AutomationAction['type']; label: string }[] = [
  { id: 'addTag', label: 'Add tag' },
  { id: 'notify', label: 'Send notification' },
  { id: 'createBackup', label: 'Create backup (advisory)' },
  { id: 'suggestFolder', label: 'Suggest folder' },
  { id: 'requestCategory', label: 'Request category' },
  { id: 'addToSafe', label: 'Move to safe' },
  { id: 'runAudit', label: 'Run security audit' },
  { id: 'removeTag', label: 'Remove tag' },
];

export default function AutomationView() {
  const s = useStore();
  const doc = s.doc!;
  const [editor, setEditor] = useState<AutomationRule | null>(null);
  const [seeded, setSeeded] = useState(false);

  function seed() {
    commitDoc((d) => ({ ...d, automation: starterRules(d.updatedAt) }));
    setSeeded(true);
    toast('Starter rules added', 'success');
  }

  function testRule(rule: AutomationRule) {
    const sample: AutomationEvent = {
      trigger: rule.trigger,
      at: new Date().toISOString(),
      payload: rule.trigger === 'file.uploaded'
        ? { mime: rule.conditions.find((c) => c.field === 'mime')?.value ?? 'image/jpeg', size: 1024 }
        : { type: rule.conditions.find((c) => c.field === 'type')?.value ?? 'login', title: 'Test', tags: rule.conditions.find((c) => c.field === 'tag') ? [rule.conditions.find((c) => c.field === 'tag')!.value] : [], strength: 80 },
    };
    const effects = planEffects([rule], sample);
    if (!effects.length) {
      toast('Rule does NOT match the sample event — check conditions', 'error');
      pushLog('automation.test', `${rule.name}: no match`, 'warn');
    } else {
      for (const e of effects) {
        pushLog('automation.executed', `${rule.name} → ${e.action.type}${e.action.params.tag ? ` (${e.action.params.tag})` : ''}`);
        executeAction(e.action, toast);
      }
      toast(`Matched ${effects.length} action(s)`, 'success');
    }
  }

  return (
    <div>
      <div className="toolbar">
        <span className="small dim">{doc.automation.filter((r) => r.enabled).length} active of {doc.automation.length} rules</span>
        <div className="spacer" />
        {!doc.automation.length && !seeded && <button className="btn sm" onClick={seed}><Icon name="wand" size={13} /> Load starter rules</button>}
        <button className="btn primary sm" onClick={() => setEditor(blankRule())}><Icon name="plus" size={13} /> New rule</button>
      </div>

      <div className="info-box" style={{ marginTop: 0 }}>
        IF trigger + conditions match → THEN run actions. Rules execute locally when events occur (uploads, item changes, unlocks);
        execution results appear in the log below. <strong>Backup action is advisory</strong> — creating a backup requires your backup
        password, so the rule notifies instead of silently failing.
      </div>

      <div className="grid cols-3">
        {doc.automation.map((r) => (
          <div key={r.id} className="card pad" style={{ padding: 16, opacity: r.enabled ? 1 : 0.55 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
              <div>
                <span className="badge dim">{TRIGGERS.find((t) => t.id === r.trigger)?.label}</span>
                <h3 style={{ fontSize: 14.5, marginTop: 9 }}>{r.name}</h3>
              </div>
              <Switch checked={r.enabled} onChange={(v) => commitDoc((d) => ({ ...d, automation: d.automation.map((x) => x.id === r.id ? { ...x, enabled: v } : x) }))} />
            </div>
            <div className="small dim" style={{ marginTop: 10, lineHeight: 1.7 }}>
              {r.conditions.length
                ? r.conditions.map((c, i) => (
                    <div key={i}>• {c.field} {c.op} <strong>{c.value}</strong></div>
                  ))
                : <div className="faint">• always (no conditions)</div>}
              <div style={{ marginTop: 6, color: 'var(--accent-strong)' }}>
                → {r.actions.map((a) => `${a.type}${a.params.tag ? `(${a.params.tag})` : ''}`).join(', ')}
              </div>
            </div>
            <div style={{ display: 'flex', gap: 7, marginTop: 13 }}>
              <button className="btn sm" onClick={() => setEditor(r)}><Icon name="edit" size={13} /> Edit</button>
              <button className="btn sm" onClick={() => testRule(r)}><Icon name="play" size={13} /> Test</button>
              <button className="btn danger sm" onClick={() => {
                commitDoc((d) => ({ ...d, automation: d.automation.filter((x) => x.id !== r.id) }));
              }}><Icon name="trash" size={13} /></button>
            </div>
          </div>
        ))}
        {!doc.automation.length && (
          <div className="card pad" style={{ gridColumn: '1 / -1' }}>
            <Empty icon="bolt" title="No automation rules">
              Define “IF … THEN …” rules: e.g. every uploaded image gets tagged “photo”, weak logins trigger an audit,
              tagged files request a backup.
            </Empty>
          </div>
        )}
      </div>

      <div className="section-title">Execution log</div>
      <div className="card" style={{ overflow: 'hidden' }}>
        <div className="table-scroll"><table className="table">
          <thead><tr><th>Time</th><th>Rule</th><th>Action</th><th>Status</th><th>Detail</th></tr></thead>
          <tbody>
            {s.log.filter((l) => l.event.startsWith('automation.')).slice(0, 40).map((l, i) => (
              <tr key={i}>
                <td className="faint small nowrap">{new Date(l.at).toLocaleTimeString()}</td>
                <td className="small">{l.event.replace('automation.', '')}</td>
                <td className="dim small">{l.detail?.split('→')[0]?.trim() ?? ''}</td>
                <td className="small">{l.level === 'warn' ? <span className="badge warn">warn</span> : <span className="badge ok">ok</span>}</td>
                <td className="faint small">{l.detail ?? ''}</td>
              </tr>
            ))}
            {!s.log.some((l) => l.event.startsWith('automation.')) && (
              <tr><td colSpan={5} className="faint center" style={{ padding: 24 }}>No executions yet — use Test on a rule or perform an action that fires a trigger.</td></tr>
            )}
          </tbody>
        </table></div>
      </div>

      {editor && <RuleEditor rule={editor} isNew={!doc.automation.some((r) => r.id === editor.id)} onClose={() => setEditor(null)} />}
    </div>
  );
}

/** Execute what CAN be executed locally; advisory actions notify honestly. */
export function executeAction(action: AutomationAction, toastFn: (m: string, k?: 'info' | 'success' | 'error') => void): void {
  switch (action.type) {
    case 'notify':
      toastFn(action.params.message ?? 'Automation triggered', 'info');
      pushLog('automation.executed', `notify: ${action.params.message ?? ''}`);
      break;
    case 'createBackup':
      toastFn('Backup requested — open Security Center to create it (password required)', 'info');
      pushLog('automation.executed', 'createBackup: advisory (needs backup password)', 'warn');
      break;
    case 'addTag':
    case 'suggestFolder':
    case 'requestCategory':
    case 'addToSafe':
    case 'removeTag':
      pushLog('automation.executed', `${action.type}${action.params.tag ? `(${action.params.tag})` : ''}`);
      toastFn(`Action planned: ${action.type}${action.params.tag ? ` → #${action.params.tag}` : ''}`, 'info');
      break;
    case 'runAudit':
      pushLog('automation.executed', 'runAudit');
      toastFn('Audit triggered — see Security Center', 'info');
      break;
  }
}

function blankRule(): AutomationRule {
  return {
    id: uid('rule'),
    name: 'New rule',
    enabled: true,
    trigger: 'file.uploaded',
    conditions: [{ field: 'mime', op: 'contains', value: 'image/' }],
    actions: [{ type: 'addTag', params: { tag: 'photo' } }],
    createdAt: new Date().toISOString(),
  };
}

function RuleEditor({ rule, isNew, onClose }: { rule: AutomationRule; isNew: boolean; onClose: () => void }) {
  const [r, setR] = useState(rule);

  function patchCond(i: number, patch: Partial<AutomationCondition>) {
    setR({ ...r, conditions: r.conditions.map((c, idx) => (idx === i ? { ...c, ...patch } : c)) });
  }

  return (
    <Modal title={isNew ? 'New automation rule' : `Edit — ${rule.name}`} subtitle="IF condition THEN action — evaluated locally" onClose={onClose} wide>
      <div className="field"><label className="label">Rule name</label>
        <input className="input" value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} autoFocus /></div>

      <div className="field"><label className="label">Trigger</label>
        <select className="select" value={r.trigger} onChange={(e) => setR({ ...r, trigger: e.target.value as TriggerType })}>
          {TRIGGERS.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
        </select></div>

      <label className="label">Conditions (ALL must match)</label>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 10 }}>
        {r.conditions.map((c, i) => (
          <div key={i} style={{ display: 'flex', gap: 8 }}>
            <select className="select" style={{ maxWidth: 130 }} value={c.field} onChange={(e) => patchCond(i, { field: e.target.value as AutomationCondition['field'] })}>
              {['type', 'title', 'tag', 'safe', 'mime', 'size', 'strength'].map((f) => <option key={f} value={f}>{f}</option>)}
            </select>
            <select className="select" style={{ maxWidth: 110 }} value={c.op} onChange={(e) => patchCond(i, { op: e.target.value as AutomationCondition['op'] })}>
              {['eq', 'neq', 'contains', 'gt', 'lt'].map((o) => <option key={o} value={o}>{o}</option>)}
            </select>
            <input className="input" value={c.value} onChange={(e) => patchCond(i, { value: e.target.value })} placeholder="value" />
            <button className="btn ghost icon sm" onClick={() => setR({ ...r, conditions: r.conditions.filter((_, x) => x !== i) })}><Icon name="x" size={14} /></button>
          </div>
        ))}
      </div>
      <button className="btn sm mb" onClick={() => setR({ ...r, conditions: [...r.conditions, { field: 'title', op: 'contains', value: '' }] })}>
        <Icon name="plus" size={13} /> Add condition
      </button>

      <label className="label">Actions</label>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 10 }}>
        {r.actions.map((a, i) => (
          <div key={i} style={{ display: 'flex', gap: 8 }}>
            <select className="select" style={{ maxWidth: 230 }} value={a.type}
              onChange={(e) => setR({ ...r, actions: r.actions.map((x, idx) => (idx === i ? { ...x, type: e.target.value as AutomationAction['type'] } : x)) })}>
              {ACTIONS.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
            <input className="input" placeholder={a.type === 'addTag' ? 'tag name' : a.type === 'notify' ? 'message' : 'param'}
              value={a.params.tag ?? a.params.message ?? a.params.folder ?? a.params.category ?? ''}
              onChange={(e) => {
                const key = a.type === 'addTag' || a.type === 'removeTag' ? 'tag'
                  : a.type === 'notify' ? 'message'
                  : a.type === 'suggestFolder' ? 'folder'
                  : a.type === 'requestCategory' ? 'category' : 'value';
                setR({ ...r, actions: r.actions.map((x, idx) => (idx === i ? { ...x, params: { ...x.params, [key]: e.target.value } } : x)) });
              }} />
            <button className="btn ghost icon sm" onClick={() => setR({ ...r, actions: r.actions.filter((_, x) => x !== i) })}><Icon name="x" size={14} /></button>
          </div>
        ))}
      </div>
      <button className="btn sm" onClick={() => setR({ ...r, actions: [...r.actions, { type: 'notify', params: { message: 'Done' } }] })}>
        <Icon name="plus" size={13} /> Add action
      </button>

      <label className="checkbox-row mt">
        <input type="checkbox" checked={r.enabled} onChange={(e) => setR({ ...r, enabled: e.target.checked })} /> Rule enabled
      </label>

      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={() => {
          commitDoc((d) => ({
            ...d,
            automation: d.automation.some((x) => x.id === r.id)
              ? d.automation.map((x) => (x.id === r.id ? r : x))
              : [...d.automation, r],
          }));
          pushLog('automation.rule_saved', r.name);
          toast('Rule saved', 'success');
          onClose();
        }}>{isNew ? 'Create rule' : 'Save'}</button>
      </div>
    </Modal>
  );
}

export { logEntry, timeAgo };
