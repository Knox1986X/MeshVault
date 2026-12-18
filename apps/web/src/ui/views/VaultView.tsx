import { useEffect, useMemo, useRef, useState } from 'react';
import { useStore, setUi, toast, pushLog } from '../../state/store.ts';
import { commitDoc, copySecret, persistNow } from '../../state/session.ts';
import {
  addItem, updateItem, deleteItem, restoreItem, duplicateItem, toggleFavorite, addTagToItems,
  moveItems, purgeItem,
} from '@vaultx/vault';
import type { VaultDoc, VaultItem, ItemType, VaultField } from '@vaultx/vault';
import { estimateStrength, generatePassword, generatePassphrase, generatePin, totp, otpauthUri } from '@vaultx/crypto';
import { Icon, Modal, TYPE_ICONS, TYPE_LABELS, Empty, StrengthBar } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

const ITEM_TYPES: ItemType[] = ['login', 'note', 'card', 'identity', 'totp', 'api_key', 'ssh_key', 'certificate', 'backup_codes', 'passkey', 'custom'];

export default function VaultView() {
  const s = useStore();
  const doc = s.doc!;
  const [editor, setEditor] = useState<{ item: VaultItem | null; draft: boolean } | null>(null);
  const [genOpen, setGenOpen] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [showDeleted, setShowDeleted] = useState(false);

  const selected = doc.items.find((i) => i.id === s.ui.selectedItemId) ?? null;

  const filtered = useMemo(() => {
    const q = s.ui.vaultSearch.toLowerCase().trim();
    return doc.items
      .filter((i) => (showDeleted ? !!i.deletedAt : !i.deletedAt))
      .filter((i) => (s.ui.vaultSafeFilter ? i.safeId === s.ui.vaultSafeFilter : true))
      .filter((i) => (s.ui.vaultTagFilter ? i.tags.includes(s.ui.vaultTagFilter) : true))
      .filter((i) => (s.ui.vaultOnlyFavorites ? i.favorite : true))
      .filter((i) => {
        if (!q) return true;
        return (
          i.title.toLowerCase().includes(q) ||
          i.tags.some((t) => t.includes(q)) ||
          (i.note ?? '').toLowerCase().includes(q) ||
          i.fields.some((f) => f.label.toLowerCase().includes(q) || (f.type !== 'password' && f.type !== 'secret' && f.value.toLowerCase().includes(q)))
        );
      })
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.title.localeCompare(b.title));
  }, [doc.items, s.ui.vaultSearch, s.ui.vaultSafeFilter, s.ui.vaultTagFilter, s.ui.vaultOnlyFavorites, showDeleted]);

  const allTags = useMemo(() => [...new Set(doc.items.filter((i) => !i.deletedAt).flatMap((i) => i.tags))].sort(), [doc.items]);

  // consume cross-view intent (new item of given type)
  useEffect(() => {
    const intent = s.ui.intent;
    if (intent?.kind !== 'new-item') return;
    setEditor({ item: null, draft: true });
    setTimeout(() => window.dispatchEvent(new CustomEvent('vaultx:edit-type', { detail: intent.itemType })), 0);
    setUi({ intent: null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [s.ui.intent]);

  return (
    <div>
      <div className="toolbar">
        <input className="input" style={{ maxWidth: 280 }} placeholder="Search items…"
          value={s.ui.vaultSearch} onChange={(e) => setUi({ vaultSearch: e.target.value })} />
        <select className="select" style={{ maxWidth: 160 }} value={s.ui.vaultSafeFilter ?? ''}
          onChange={(e) => setUi({ vaultSafeFilter: e.target.value || null })}>
          <option value="">All safes</option>
          {doc.safes.map((sf) => <option key={sf.id} value={sf.id}>{sf.icon} {sf.name}</option>)}
        </select>
        <button className={`btn sm${s.ui.vaultOnlyFavorites ? ' primary' : ''}`}
          onClick={() => setUi({ vaultOnlyFavorites: !s.ui.vaultOnlyFavorites })}>
          <Icon name="star" size={13} /> Favorites
        </button>
        <button className="btn sm" onClick={() => setShowDeleted(!showDeleted)}>
          <Icon name="trash" size={13} /> {showDeleted ? 'Hide trash' : 'Trash'}
        </button>
        <div className="spacer" />
        <button className="btn sm" onClick={() => setGenOpen(true)}><Icon name="wand" size={13} /> Generator</button>
        <button className="btn primary sm" onClick={() => setEditor({ item: null, draft: true })}>
          <Icon name="plus" size={13} /> New item
        </button>
      </div>

      {allTags.length > 0 && (
        <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', marginBottom: 14 }}>
          {allTags.map((t) => (
            <span key={t} className={`tag-chip${s.ui.vaultTagFilter === t ? ' on' : ''}`}
              onClick={() => setUi({ vaultTagFilter: s.ui.vaultTagFilter === t ? null : t })}>#{t}</span>
          ))}
          {s.ui.vaultTagFilter && <button className="btn ghost sm" onClick={() => setUi({ vaultTagFilter: null })}><Icon name="x" size={12} /></button>}
        </div>
      )}

      <div className="split">
        <div className="card" style={{ overflow: 'hidden' }}>
          <div className="list" style={{ maxHeight: 'calc(100vh - 230px)', overflowY: 'auto', padding: 6 }}>
            {filtered.map((i) => (
              <div key={i.id} className={`row${selected?.id === i.id ? ' selected' : ''}`}
                onClick={() => setUi({ selectedItemId: i.id })}>
                <div className="row-icon"><Icon name={TYPE_ICONS[i.type] ?? 'file'} /></div>
                <div className="row-main">
                  <div className="row-title" style={{ opacity: i.deletedAt ? 0.5 : 1 }}>
                    {i.title || 'Untitled'} {i.deletedAt && <span className="badge err" style={{ marginLeft: 6 }}>trash</span>}
                  </div>
                  <div className="row-sub">
                    {TYPE_LABELS[i.type]} · {doc.safes.find((x) => x.id === i.safeId)?.name}
                    {i.tags.length ? ` · ${i.tags.map((t) => '#' + t).join(' ')}` : ''}
                  </div>
                </div>
                {i.favorite && !i.deletedAt && <Icon name="star" size={13} style={{ color: 'var(--warn)' }} />}
              </div>
            ))}
            {!filtered.length && (
              <Empty icon="key" title={showDeleted ? 'Trash is empty' : 'No items'}>
                {showDeleted ? 'Deleted items stay here until you purge them.' : 'Create your first login, card, API key or secure note.'}
              </Empty>
            )}
          </div>
        </div>

        <div>
          {selected ? (
            <ItemDetail item={selected} doc={doc}
              onEdit={() => setEditor({ item: selected, draft: false })}
              onDelete={() => (selected.deletedAt ? commitDoc((d) => purgeItem(d, selected.id)) : setConfirmDelete(selected.id))}
              onRestore={() => commitDoc((d) => restoreItem(d, selected.id))} />
          ) : (
            <div className="card pad">
              <Empty icon="key" title="Select an item">
                Choose an item from the list, or create a new one. All values are encrypted with AES-256-GCM on this device.
              </Empty>
            </div>
          )}
        </div>
      </div>

      {editor && (
        <ItemEditor item={editor.item} doc={doc}
          onClose={() => setEditor(null)}
          onCreated={(id) => { setUi({ selectedItemId: id }); setEditor(null); }} />
      )}
      {genOpen && <GeneratorModal onClose={() => setGenOpen(false)} />}
      {confirmDelete && (
        <Modal title="Move to trash?" subtitle="The item can be restored from Trash until purged." onClose={() => setConfirmDelete(null)}>
          <div className="modal-actions">
            <button className="btn" onClick={() => setConfirmDelete(null)}>Cancel</button>
            <button className="btn danger" onClick={() => {
              commitDoc((d) => deleteItem(d, confirmDelete));
              setUi({ selectedItemId: null });
              pushLog('item.deleted', doc.items.find((i) => i.id === confirmDelete)?.title, 'warn');
              setConfirmDelete(null);
              toast('Moved to trash', 'info');
            }}>Move to trash</button>
          </div>
        </Modal>
      )}
    </div>
  );
}

function defaultFieldsFor(type: ItemType): Partial<VaultField>[] {
  switch (type) {
    case 'login': return [
      { label: 'Username', type: 'username', value: '' },
      { label: 'Password', type: 'password', value: '' },
      { label: 'URL', type: 'url', value: '' },
    ];
    case 'totp': return [
      { label: 'Secret (base32)', type: 'totp', value: '' },
      { label: 'Account', type: 'text', value: '' },
    ];
    case 'api_key': return [{ label: 'API key', type: 'secret', value: '' }, { label: 'Endpoint', type: 'url', value: '' }];
    case 'ssh_key': return [{ label: 'Private key', type: 'secret', value: '' }, { label: 'Fingerprint', type: 'text', value: '' }];
    case 'card': return [
      { label: 'Cardholder', type: 'text', value: '' },
      { label: 'Number', type: 'secret', value: '' },
      { label: 'Expiry', type: 'text', value: '' },
      { label: 'CVV', type: 'secret', value: '' },
    ];
    case 'backup_codes': return [{ label: 'Codes', type: 'secret', value: '' }];
    case 'certificate': return [{ label: 'Certificate (PEM)', type: 'secret', value: '' }, { label: 'Expires', type: 'date', value: '' }];
    case 'identity': return [
      { label: 'Full name', type: 'text', value: '' }, { label: 'Email', type: 'email', value: '' },
      { label: 'Phone', type: 'tel', value: '' }, { label: 'Address', type: 'text', value: '' },
    ];
    case 'note': return [{ label: 'Note', type: 'note', value: '' }];
    case 'passkey': return [{ label: 'RP ID', type: 'text', value: '' }, { label: 'Credential ID', type: 'text', value: '' }];
    default: return [{ label: 'Value', type: 'text', value: '' }];
  }
}

// ---------- detail ----------

function ItemDetail({ item, doc, onEdit, onDelete, onRestore }: {
  item: VaultItem; doc: VaultDoc; onEdit: () => void; onDelete: () => void; onRestore: () => void;
}) {
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [histOpen, setHistOpen] = useState(false);

  return (
    <div className="card detail">
      <div className="detail-head">
        <div className="detail-icon"><Icon name={TYPE_ICONS[item.type] ?? 'file'} size={22} /></div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h3 style={{ fontSize: 17, overflow: 'hidden', textOverflow: 'ellipsis' }}>{item.title || 'Untitled'}</h3>
          <div className="small faint" style={{ marginTop: 3 }}>
            {TYPE_LABELS[item.type]} · {doc.safes.find((x) => x.id === item.safeId)?.name} · rev {item.rev} · {timeAgo(item.updatedAt)}
          </div>
        </div>
        <button className="btn ghost icon" title={item.favorite ? 'Unfavorite' : 'Favorite'}
          onClick={() => commitDoc((d) => toggleFavorite(d, item.id))}>
          <Icon name="star" style={{ color: item.favorite ? 'var(--warn)' : undefined }} />
        </button>
      </div>

      {item.tags.length > 0 && (
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
          {item.tags.map((t) => <span key={t} className="tag-chip">#{t}</span>)}
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {item.fields.map((f) => (
          <div key={f.id}>
            <div className="label" style={{ marginBottom: 5 }}>{f.label}</div>
            {f.type === 'password' || f.type === 'secret' || f.type === 'totp' ? (
              <>
                <div className="secret-field">
                  <span className={`secret-value${revealed[f.id] ? '' : ' masked'}`}>
                    {revealed[f.id] ? f.value || '—' : '•'.repeat(Math.min(18, Math.max(8, f.value.length)))}
                  </span>
                  <button className="btn ghost icon sm" onClick={() => setRevealed({ ...revealed, [f.id]: !revealed[f.id] })} title="Reveal">
                    <Icon name={revealed[f.id] ? 'eye-off' : 'eye'} size={14} />
                  </button>
                  <button className="btn ghost icon sm" disabled={!f.value} onClick={() => void copySecret(f.value, f.label)} title="Copy">
                    <Icon name="copy" size={14} />
                  </button>
                </div>
                {f.type === 'password' && f.value && <StrengthBarWithLabel value={f.value} />}
                {f.type === 'totp' && f.value && <TotpBox secret={f.value} />}
                {f.type === 'secret' && item.type === 'ssh_key' && f.label.toLowerCase().includes('private') && (
                  <div className="hint">SSH private key — copy never touches logs or analytics.</div>
                )}
              </>
            ) : (
              <div className="secret-field">
                <span className="secret-value" style={{ whiteSpace: 'pre-wrap' }}>
                  {f.type === 'url' && f.value ? <a href={safeUrl(f.value)} target="_blank" rel="noreferrer noopener">{f.value}</a> : (f.value || '—')}
                </span>
                {f.value && <button className="btn ghost icon sm" onClick={() => void copySecret(f.value, f.label)}><Icon name="copy" size={14} /></button>}
              </div>
            )}
          </div>
        ))}

        {item.note && (
          <div>
            <div className="label" style={{ marginBottom: 5 }}>Notes</div>
            <div className="secret-field" style={{ alignItems: 'flex-start' }}>
              <span className="secret-value" style={{ whiteSpace: 'pre-wrap' }}>{item.note}</span>
            </div>
          </div>
        )}
      </div>

      {item.type === 'login' && (() => {
        const url = item.fields.find((f) => f.type === 'url')?.value;
        return url ? (
          <button className="btn sm mt" onClick={() => window.open(safeUrl(url), '_blank', 'noopener')}>
            <Icon name="external" size={13} /> Open site
          </button>
        ) : null;
      })()}

      <div style={{ display: 'flex', gap: 8, marginTop: 18, flexWrap: 'wrap' }}>
        {!item.deletedAt && <button className="btn primary sm" onClick={onEdit}><Icon name="edit" size={13} /> Edit</button>}
        {item.deletedAt && <button className="btn primary sm" onClick={onRestore}><Icon name="refresh" size={13} /> Restore</button>}
        <button className="btn sm" onClick={() => commitDoc((d) => duplicateItem(d, item.id).doc)}><Icon name="copy" size={13} /> Duplicate</button>
        <button className="btn sm" onClick={() => setHistOpen(true)} disabled={!item.history.length}><Icon name="history" size={13} /> History</button>
        <button className="btn danger sm" onClick={onDelete}><Icon name="trash" size={13} /> {item.deletedAt ? 'Purge' : 'Delete'}</button>
      </div>

      {histOpen && (
        <Modal title={`History — ${item.title}`} subtitle={`${item.history.length} previous version(s)`} onClose={() => setHistOpen(false)}>
          <div className="list">
            {item.history.map((h, idx) => (
              <div key={idx} className="row" style={{ cursor: 'default', alignItems: 'flex-start' }}>
                <div className="row-icon"><Icon name="clock" size={14} /></div>
                <div className="row-main">
                  <div className="row-title" style={{ fontSize: 13 }}>{new Date(h.at).toLocaleString()}</div>
                  <div className="row-sub" style={{ whiteSpace: 'normal' }}>
                    {h.fields.filter((f) => f.type === 'password' || f.type === 'secret')
                      .map((f) => `${f.label}: ${f.value.slice(0, 3)}•••`).join(' · ') || 'title/notes changed'}
                  </div>
                </div>
              </div>
            ))}
          </div>
          <div className="hint">History is stored encrypted inside the vault document (ring buffer, 25 max).</div>
        </Modal>
      )}
    </div>
  );
}

function safeUrl(u: string): string {
  try {
    const url = new URL(u.includes('://') ? u : `https://${u}`);
    if (!['http:', 'https:'].includes(url.protocol)) return '#';
    return url.toString();
  } catch { return '#'; }
}

function StrengthBarWithLabel({ value }: { value: string }) {
  const s = estimateStrength(value);
  return (
    <div style={{ marginTop: 6 }}>
      <StrengthBar bits={s.bits} />
      <div className="hint" style={{ display: 'flex', justifyContent: 'space-between' }}>
        <span>{s.label} · {s.bits} bits{s.warnings.length ? ` · ${s.warnings[0]}` : ''}</span>
      </div>
    </div>
  );
}

function TotpBox({ secret }: { secret: string }) {
  const [code, setCode] = useState({ code: '------', remainingMs: 30000, period: 30 });
  const timer = useRef<number | null>(null);

  useEffect(() => {
    let alive = true;
    const b32 = secret.replace(/\s/g, '').toUpperCase();
    const run = async () => {
      try {
        const { fromBase32 } = await import('@vaultx/crypto');
        const r = await totp(fromBase32(b32));
        if (alive) setCode(r);
      } catch {
        if (alive) setCode({ code: 'invalid', remainingMs: 0, period: 30 });
      }
    };
    void run();
    timer.current = window.setInterval(run, 1000);
    return () => { alive = false; if (timer.current) window.clearInterval(timer.current); };
  }, [secret]);

  const pct = (code.remainingMs / (code.period * 1000)) * 100;
  return (
    <div className="mt" style={{ background: 'var(--bg-elev)', border: '1px solid var(--border)', borderRadius: 9, padding: '10px 12px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <span className="totp-code">{code.code}</span>
        <button className="btn ghost icon sm" onClick={() => void copySecret(code.code, 'TOTP code')}><Icon name="copy" size={14} /></button>
        <span className="small faint" style={{ marginLeft: 'auto' }}>{Math.ceil(code.remainingMs / 1000)}s</span>
      </div>
      <div className="progress" style={{ marginTop: 8 }}>
        <div style={{ width: `${pct}%`, background: pct < 25 ? 'var(--err)' : undefined }} />
      </div>
    </div>
  );
}

// ---------- editor ----------

function ItemEditor({ item, doc, onClose, onCreated }: {
  item: VaultItem | null; doc: VaultDoc; onClose: () => void; onCreated: (id: string) => void;
}) {
  const isNew = !item;
  const [title, setTitle] = useState(item?.title ?? '');
  const [type, setType] = useState<ItemType>(item?.type ?? 'login');
  const [safeId, setSafeId] = useState(item?.safeId ?? doc.safes[0].id);
  const [tags, setTags] = useState((item?.tags ?? []).join(', '));
  const [note, setNote] = useState(item?.note ?? '');
  const [fields, setFields] = useState<VaultField[]>(
    item ? item.fields.map((f) => ({ ...f })) : defaultFieldsFor('login').map((f, i) => ({ id: `f_new_${i}`, label: f.label!, type: f.type!, value: f.value ?? '' })),
  );
  const [pwGen, setPwGen] = useState<string | null>(null);

  useEffect(() => {
    const h = (e: Event) => {
      const t = (e as CustomEvent<string>).detail as ItemType;
      setType(t);
      setFields(defaultFieldsFor(t).map((f, i) => ({ id: `f_new_${i}`, label: f.label!, type: f.type!, value: f.value ?? '' })));
    };
    window.addEventListener('vaultx:edit-type', h);
    return () => window.removeEventListener('vaultx:edit-type', h);
  }, []);

  function save() {
    const tagList = tags.split(',').map((t) => t.trim().replace(/^#/, '')).filter(Boolean);
    if (isNew) {
      let createdId = '';
      commitDoc((d) => {
        const r = addItem(d, { safeId, type, title: title || 'Untitled', note: note || undefined, tags: tagList, fields });
        createdId = r.item.id;
        return r.doc;
      });
      pushLog('item.created', `${type}: ${title || 'Untitled'}`);
      onCreated(createdId);
    } else {
      commitDoc((d) => updateItem(d, item!.id, { title: title || 'Untitled', note: note || undefined, tags: tagList, fields, safeId, type }).doc);
      pushLog('item.updated', title);
      onCreated(item!.id);
    }
    toast(isNew ? 'Item created' : 'Item saved', 'success');
  }

  return (
    <Modal title={isNew ? 'New item' : `Edit — ${item.title}`} subtitle="Encrypted with AES-256-GCM before storage" onClose={onClose} wide>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field">
          <label className="label">Title</label>
          <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. GitHub" autoFocus />
        </div>
        <div className="field">
          <label className="label">Type</label>
          <select className="select" value={type} disabled={!isNew}
            onChange={(e) => {
              const t = e.target.value as ItemType;
              setType(t);
              if (isNew) setFields(defaultFieldsFor(t).map((f, i) => ({ id: `f_new_${i}`, label: f.label!, type: f.type!, value: f.value ?? '' })));
            }}>
            {ITEM_TYPES.map((t) => <option key={t} value={t}>{TYPE_LABELS[t]}</option>)}
          </select>
        </div>
        <div className="field">
          <label className="label">Safe</label>
          <select className="select" value={safeId} onChange={(e) => setSafeId(e.target.value)}>
            {doc.safes.map((sf) => <option key={sf.id} value={sf.id}>{sf.icon} {sf.name}</option>)}
          </select>
        </div>
        <div className="field">
          <label className="label">Tags (comma separated)</label>
          <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="work, important" />
        </div>
      </div>

      <label className="label">Fields</label>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 9, marginBottom: 12 }}>
        {fields.map((f, idx) => (
          <div key={f.id} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input className="input" style={{ maxWidth: 150 }} value={f.label}
              onChange={(e) => setFields(fields.map((x, i) => (i === idx ? { ...x, label: e.target.value } : x)))} />
            <select className="select" style={{ maxWidth: 120 }} value={f.type}
              onChange={(e) => setFields(fields.map((x, i) => (i === idx ? { ...x, type: e.target.value as VaultField['type'] } : x)))}>
              {['text', 'username', 'password', 'secret', 'url', 'email', 'tel', 'date', 'number', 'note', 'totp'].map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <input className="input" type={f.type === 'password' && pwGen === null ? 'password' : 'text'} value={f.value}
              onChange={(e) => setFields(fields.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x)))} />
            {(f.type === 'password' || f.type === 'secret') && (
              <button className="btn ghost icon sm" title="Generate"
                onClick={() => {
                  const pw = generatePassword({ length: 24 });
                  setFields(fields.map((x, i) => (i === idx ? { ...x, value: pw } : x)));
                }}>
                <Icon name="wand" size={14} />
              </button>
            )}
            <button className="btn ghost icon sm" onClick={() => setFields(fields.filter((_, i) => i !== idx))} title="Remove">
              <Icon name="x" size={14} />
            </button>
          </div>
        ))}
      </div>
      <button className="btn sm" onClick={() => setFields([...fields, { id: `f_${Date.now()}`, label: 'Field', type: 'text', value: '' }])}>
        <Icon name="plus" size={13} /> Add field
      </button>

      <div className="field mt">
        <label className="label">Notes</label>
        <textarea className="textarea" style={{ fontFamily: 'var(--font)' }} value={note} onChange={(e) => setNote(e.target.value)} rows={3} />
      </div>

      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save}>{isNew ? 'Create item' : 'Save changes'}</button>
      </div>
    </Modal>
  );
}

// ---------- generator ----------

function GeneratorModal({ onClose }: { onClose: () => void }) {
  const [mode, setMode] = useState<'password' | 'passphrase' | 'pin'>('password');
  const [len, setLen] = useState(20);
  const [words, setWords] = useState(6);
  const [pinLen, setPinLen] = useState(6);
  const [opts, setOpts] = useState({ upper: true, lower: true, digits: true, symbols: true, excludeAmbiguous: false });
  const [result, setResult] = useState('');

  useEffect(() => { regenerate(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [mode, len, words, pinLen, opts]);

  function regenerate() {
    const r =
      mode === 'password' ? generatePassword({ length: len, ...opts })
      : mode === 'passphrase' ? generatePassphrase({ words })
      : generatePin({ length: pinLen, avoidRepeats: true, avoidSequential: true });
    setResult(r);
  }

  const strength = mode === 'pin' ? estimateStrength(result) : estimateStrength(result);

  return (
    <Modal title="Generator" subtitle="Cryptographically random · local CSPRNG" onClose={onClose}>
      <div className="seg" style={{ marginBottom: 16 }}>
        {(['password', 'passphrase', 'pin'] as const).map((m) => (
          <button key={m} className={mode === m ? 'on' : ''} onClick={() => setMode(m)}>{m}</button>
        ))}
      </div>

      <div className="secret-field" style={{ padding: '13px 14px' }}>
        <span className="secret-value" style={{ fontSize: 15, wordBreak: 'break-all', whiteSpace: 'pre-wrap' }}>{result}</span>
        <button className="btn ghost icon" onClick={regenerate} title="Regenerate"><Icon name="refresh" /></button>
        <button className="btn ghost icon" onClick={() => void copySecret(result, 'generated value')} title="Copy"><Icon name="copy" /></button>
      </div>
      <StrengthBar bits={strength.bits} />
      <div className="hint" style={{ display: 'flex', justifyContent: 'space-between' }}>
        <span>{strength.label} · {strength.bits} bits</span>
        <button className="btn ghost sm" onClick={regenerate}><Icon name="refresh" size={12} /> Regenerate</button>
      </div>

      <div className="mt">
        {mode === 'password' && (
          <>
            <div className="field">
              <label className="label">Length: {len}</label>
              <input type="range" min={8} max={64} value={len} onChange={(e) => setLen(+e.target.value)} style={{ width: '100%', accentColor: 'var(--accent)' }} />
            </div>
            <label className="checkbox-row"><input type="checkbox" checked={opts.upper} onChange={(e) => setOpts({ ...opts, upper: e.target.checked })} /> Uppercase (A–Z)</label>
            <label className="checkbox-row"><input type="checkbox" checked={opts.lower} onChange={(e) => setOpts({ ...opts, lower: e.target.checked })} /> Lowercase (a–z)</label>
            <label className="checkbox-row"><input type="checkbox" checked={opts.digits} onChange={(e) => setOpts({ ...opts, digits: e.target.checked })} /> Digits (0–9)</label>
            <label className="checkbox-row"><input type="checkbox" checked={opts.symbols} onChange={(e) => setOpts({ ...opts, symbols: e.target.checked })} /> Symbols (!@#$…)</label>
            <label className="checkbox-row"><input type="checkbox" checked={opts.excludeAmbiguous} onChange={(e) => setOpts({ ...opts, excludeAmbiguous: e.target.checked })} /> Exclude look-alikes (0/O, 1/l/I)</label>
          </>
        )}
        {mode === 'passphrase' && (
          <div className="field">
            <label className="label">Words: {words} ({(words * Math.log2(1244)).toFixed(0)} bits from vocabulary)</label>
            <input type="range" min={3} max={12} value={words} onChange={(e) => setWords(+e.target.value)} style={{ width: '100%', accentColor: 'var(--accent)' }} />
            <div className="hint">Diceware-style from a 1,244-word curated list · separator “-”</div>
          </div>
        )}
        {mode === 'pin' && (
          <div className="field">
            <label className="label">Digits: {pinLen}</label>
            <input type="range" min={4} max={16} value={pinLen} onChange={(e) => setPinLen(+e.target.value)} style={{ width: '100%', accentColor: 'var(--accent)' }} />
            <div className="hint">Repeats and sequential runs avoided</div>
          </div>
        )}
      </div>

      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Close</button>
        <button className="btn primary" onClick={() => { void copySecret(result, 'generated value'); }}>Copy & close</button>
      </div>
    </Modal>
  );
}

export { purgeItem, moveItems, addTagToItems, persistNow, otpauthUri };
