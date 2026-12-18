import { useState } from 'react';
import { useStore, toast, pushLog } from '../../state/store.ts';
import { commitDoc, copySecret } from '../../state/session.ts';
import { uid, addItem } from '@vaultx/vault';
import type { AiProvider, Prompt, AiProfile } from '@vaultx/vault';
import { Icon, Modal, Empty } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

type Tab = 'providers' | 'prompts' | 'profiles' | 'models';

export default function AiView() {
  const s = useStore();
  const doc = s.doc!;
  const [tab, setTab] = useState<Tab>('providers');
  const [providerModal, setProviderModal] = useState<AiProvider | null>(null);
  const [promptModal, setPromptModal] = useState<Prompt | null>(null);
  const [profileModal, setProfileModal] = useState<AiProfile | null>(null);

  const prompts = doc.ai.prompts.filter((p) => !p.deletedAt);

  return (
    <div>
      <div className="toolbar">
        <div className="seg">
          {(['providers', 'prompts', 'profiles', 'models'] as const).map((t) => (
            <button key={t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>{t}</button>
          ))}
        </div>
        <div className="spacer" />
        {tab === 'providers' && <button className="btn primary sm" onClick={() => setProviderModal(blankProvider())}><Icon name="plus" size={13} /> Add provider</button>}
        {tab === 'prompts' && <button className="btn primary sm" onClick={() => setPromptModal(blankPrompt())}><Icon name="plus" size={13} /> New prompt</button>}
        {tab === 'profiles' && <button className="btn primary sm" onClick={() => setProfileModal(blankProfile(doc.ai.providers))}><Icon name="plus" size={13} /> New profile</button>}
      </div>

      <div className="info-box" style={{ marginTop: 0 }}>
        <strong>AI Vault</strong> stores provider endpoints, API keys, models, prompts with versioning and environment profiles —
        all encrypted inside the vault. Keys are never written to logs, analytics or the security log.
        <strong> Network calls from the Playground require the desktop shell</strong> (browser CORS); in the web app you can build and
        copy request payloads only. Status below is always marked honestly.
      </div>

      {tab === 'providers' && (
        <div className="grid cols-3">
          {doc.ai.providers.map((p) => (
            <div key={p.id} className="card pad" style={{ padding: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div className="detail-icon" style={{ width: 38, height: 38, fontSize: 17 }}><Icon name="ai" /></div>
                <div style={{ display: 'flex', gap: 5 }}>
                  <button className="btn ghost icon sm" onClick={() => setProviderModal(p)}><Icon name="edit" size={14} /></button>
                  <button className="btn ghost icon sm" onClick={() => {
                    commitDoc((d) => ({ ...d, ai: { ...d.ai, providers: d.ai.providers.filter((x) => x.id !== p.id) } }));
                    toast('Provider removed', 'info');
                  }}><Icon name="trash" size={14} /></button>
                </div>
              </div>
              <h3 style={{ fontSize: 15, marginTop: 10 }}>{p.name}</h3>
              <div className="faint small" style={{ marginTop: 4, wordBreak: 'break-all' }}>{p.baseUrl}</div>
              <div style={{ display: 'flex', gap: 6, marginTop: 12, flexWrap: 'wrap' }}>
                <span className="badge dim">{doc.ai.models.filter((m) => m.providerId === p.id).length} models</span>
                <span className="badge dim">{doc.ai.keyRotation.filter((r) => r.providerId === p.id).length} rotation rules</span>
              </div>
              {p.docs && <div className="hint" style={{ marginTop: 10 }}>{p.docs.slice(0, 140)}</div>}
            </div>
          ))}
          {!doc.ai.providers.length && (
            <div className="card pad" style={{ gridColumn: '1 / -1' }}>
              <Empty icon="ai" title="No providers yet">
                Add OpenAI, Anthropic, local Ollama or any OpenAI-compatible endpoint. API keys are stored as encrypted secret fields.
              </Empty>
            </div>
          )}
        </div>
      )}

      {tab === 'prompts' && (
        <div className="split" style={{ gridTemplateColumns: '320px 1fr' }}>
          <div className="card" style={{ overflow: 'hidden' }}>
            <div className="list" style={{ padding: 6, maxHeight: 'calc(100vh - 260px)', overflowY: 'auto' }}>
              {prompts.map((p) => (
                <div key={p.id} className={`row${promptModal?.id === p.id ? ' selected' : ''}`} onClick={() => setPromptModal(p)}>
                  <div className="row-icon" style={{ width: 30, height: 30 }}><Icon name="wand" size={14} /></div>
                  <div className="row-main">
                    <div className="row-title" style={{ fontSize: 13.2 }}>{p.name}</div>
                    <div className="row-sub">{p.category} · v{p.versions.length + 1} · {timeAgo(p.updatedAt)}</div>
                  </div>
                </div>
              ))}
              {!prompts.length && <Empty icon="wand" title="No prompts">Build a library with categories, variables and version history.</Empty>}
            </div>
          </div>
          <div className="card pad">
            {promptModal ? (
              <PromptEditor prompt={promptModal} onClose={() => setPromptModal(null)} />
            ) : (
              <Empty icon="wand" title="Prompt library">
                Select a prompt or create one. Variables like {'{{topic}}'} are detected automatically; every save creates a version entry.
              </Empty>
            )}
          </div>
        </div>
      )}

      {tab === 'profiles' && (
        <div className="grid cols-3">
          {doc.ai.profiles.map((p) => {
            const prov = doc.ai.providers.find((x) => x.id === p.providerId);
            return (
              <div key={p.id} className="card pad" style={{ padding: 16 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span className="badge">{p.environment}</span>
                  <button className="btn ghost icon sm" onClick={() => {
                    commitDoc((d) => ({ ...d, ai: { ...d.ai, profiles: d.ai.profiles.filter((x) => x.id !== p.id) } }));
                  }}><Icon name="trash" size={14} /></button>
                </div>
                <h3 style={{ fontSize: 15, marginTop: 10 }}>{p.name}</h3>
                <div className="small dim mt">{prov?.name ?? 'unknown provider'} · {p.model}</div>
                <pre className="textarea mt" style={{ fontSize: 12, maxHeight: 140 }}>{JSON.stringify(p.params, null, 2)}</pre>
              </div>
            );
          })}
          {!doc.ai.profiles.length && (
            <div className="card pad" style={{ gridColumn: '1 / -1' }}>
              <Empty icon="settings" title="Environment profiles">
                Separate parameter sets per project (e.g. “prod-gpt”, “local-llama”) — switch models without editing prompts.
              </Empty>
            </div>
          )}
        </div>
      )}

      {tab === 'models' && (
        <div className="card" style={{ overflow: 'hidden' }}>
          <div className="table-scroll"><table className="table">
            <thead><tr><th>Model</th><th>Provider</th><th>Context</th><th>Notes</th></tr></thead>
            <tbody>
              {doc.ai.models.map((m) => (
                <tr key={m.id}>
                  <td style={{ fontWeight: 600 }}>{m.name}</td>
                  <td className="dim">{doc.ai.providers.find((p) => p.id === m.providerId)?.name ?? '—'}</td>
                  <td className="dim">{m.contextWindow ? `${(m.contextWindow / 1000).toFixed(0)}k` : '—'}</td>
                  <td className="faint small">{m.notes ?? ''}</td>
                </tr>
              ))}
              {!doc.ai.models.length && <tr><td colSpan={4}><Empty icon="database" title="No models catalogued">Add models you use with providers for quick reference.</Empty></td></tr>}
            </tbody>
          </table></div>
        </div>
      )}

      {providerModal && (
        <ProviderEditor provider={providerModal}
          isNew={!doc.ai.providers.some((p) => p.id === providerModal.id)}
          onClose={() => setProviderModal(null)} />
      )}
      {profileModal && <ProfileEditor profile={profileModal} doc={doc} onClose={() => setProfileModal(null)} />}
    </div>
  );
}

function blankProvider(): AiProvider {
  return { id: uid('prov'), name: '', baseUrl: '', docs: '', createdAt: new Date().toISOString() };
}

function blankPrompt(): Prompt {
  return { id: uid('prompt'), name: 'New prompt', category: 'general', body: '', variables: [], versions: [], tags: [], createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
}

function blankProfile(providers: AiProvider[]): AiProfile {
  return { id: uid('prof'), name: 'New profile', providerId: providers[0]?.id ?? '', model: '', params: { temperature: 0.7 }, environment: 'dev' };
}

function ProviderEditor({ provider, isNew, onClose }: { provider: AiProvider; isNew: boolean; onClose: () => void }) {
  const [p, setP] = useState(provider);
  const [key, setKey] = useState('');
  const [showKey, setShowKey] = useState(false);

  function save() {
    if (!p.name.trim() || !p.baseUrl.trim()) { toast('Name and endpoint required', 'error'); return; }
    commitDoc((d) => {
      const providers = isNew ? [...d.ai.providers, p] : d.ai.providers.map((x) => (x.id === p.id ? p : x));
      let ai = { ...d.ai, providers };
      if (key) {
        // store the API key as an encrypted vault item (typed api_key) linked by note
        const r = addItem(d, {
          safeId: d.safes.find((s) => s.name === 'AI')?.id ?? d.safes[0].id,
          type: 'api_key',
          title: `${p.name} API key`,
          note: `provider:${p.id}`,
          tags: ['ai', 'apikey'],
          fields: [{ label: 'Key', type: 'secret', value: key }, { label: 'Endpoint', type: 'url', value: p.baseUrl }],
        });
        ai = { ...ai, providers: ai.providers.map((x) => (x.id === p.id ? { ...x, apiKeyFieldId: r.item.id } : x)) };
        return { ...r.doc, ai };
      }
      return { ...d, ai };
    });
    pushLog('ai.provider_saved', p.name);
    toast(isNew ? 'Provider added' : 'Provider saved', 'success');
    onClose();
  }

  return (
    <Modal title={isNew ? 'Add AI provider' : `Edit — ${provider.name}`} subtitle="API keys are stored as encrypted vault items" onClose={onClose}>
      <div className="field"><label className="label">Name</label>
        <input className="input" value={p.name} onChange={(e) => setP({ ...p, name: e.target.value })} placeholder="OpenAI" autoFocus /></div>
      <div className="field"><label className="label">Base URL</label>
        <input className="input" value={p.baseUrl} onChange={(e) => setP({ ...p, baseUrl: e.target.value })} placeholder="https://api.openai.com/v1" /></div>
      <div className="field"><label className="label">API key {p.apiKeyFieldId && '— stored in vault'}</label>
        <div style={{ display: 'flex', gap: 8 }}>
          <input className="input" type={showKey ? 'text' : 'password'} value={key} onChange={(e) => setKey(e.target.value)}
            placeholder={p.apiKeyFieldId ? '•••••• (leave blank to keep)' : 'sk-…'} />
          <button className="btn icon" onClick={() => setShowKey(!showKey)}><Icon name={showKey ? 'eye-off' : 'eye'} /></button>
        </div>
        <div className="hint">Never logged. Rotation reminders can be added in Security Center.</div>
      </div>
      <div className="field"><label className="label">Docs / notes</label>
        <textarea className="textarea" style={{ fontFamily: 'var(--font)' }} rows={3} value={p.docs} onChange={(e) => setP({ ...p, docs: e.target.value })} /></div>
      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save}>{isNew ? 'Add provider' : 'Save'}</button>
      </div>
    </Modal>
  );
}

function PromptEditor({ prompt, onClose }: { prompt: Prompt; onClose: () => void }) {
  const providers = useProviders();
  const [p, setP] = useState(prompt);
  const [body, setBody] = useState(prompt.body);
  const [name, setName] = useState(prompt.name);
  const [category, setCategory] = useState(prompt.category);
  const [showVersions, setShowVersions] = useState(false);
  const [playOpen, setPlayOpen] = useState(false);

  const variables = [...body.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]);

  function save(versionNote?: string) {
    const changed = body !== prompt.body;
    const next: Prompt = {
      ...p,
      name: name || 'Untitled prompt',
      category,
      body,
      variables: [...new Set(variables)],
      versions: changed ? [{ at: new Date().toISOString(), body: prompt.body, note: versionNote }, ...p.versions].slice(0, 50) : p.versions,
      updatedAt: new Date().toISOString(),
    };
    commitDoc((d) => ({ ...d, ai: { ...d.ai, prompts: d.ai.prompts.map((x) => (x.id === next.id ? next : x)) } }));
    setP(next);
    pushLog('ai.prompt_saved', next.name);
    toast(changed ? 'Prompt saved — new version recorded' : 'Prompt saved', 'success');
  }

  return (
    <div>
      <div style={{ display: 'flex', gap: 9, marginBottom: 12, alignItems: 'center' }}>
        <input className="input" style={{ fontWeight: 650, fontSize: 15 }} value={name} onChange={(e) => setName(e.target.value)} />
        <input className="input" style={{ maxWidth: 150 }} value={category} onChange={(e) => setCategory(e.target.value)} placeholder="category" />
        <div className="spacer" />
        <button className="btn sm" onClick={() => setShowVersions(!showVersions)} disabled={!p.versions.length}>
          <Icon name="history" size={13} /> v{p.versions.length + 1}{p.versions.length ? ` (${p.versions.length} prev)` : ''}
        </button>
        <button className="btn sm" onClick={() => setPlayOpen(true)}><Icon name="play" size={13} /> Build request</button>
        <button className="btn primary sm" onClick={() => save()}><Icon name="save" size={13} /> Save</button>
      </div>

      <textarea className="textarea" style={{ minHeight: 300, fontFamily: 'var(--mono)' }} value={body}
        onChange={(e) => setBody(e.target.value)}
        placeholder={'You are a helpful assistant. Summarize {{topic}} in {{n}} bullet points.'} />

      <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', marginTop: 10, alignItems: 'center' }}>
        <span className="label" style={{ margin: 0 }}>Variables:</span>
        {variables.length ? [...new Set(variables)].map((v) => <span key={v} className="badge">{`{{${v}}}`}</span>) : <span className="faint small">none detected</span>}
        <span className="spacer" />
        <button className="btn danger sm" onClick={() => {
          commitDoc((d) => ({ ...d, ai: { ...d.ai, prompts: d.ai.prompts.map((x) => (x.id === p.id ? { ...x, deletedAt: new Date().toISOString() } : x)) } }));
          toast('Prompt deleted', 'info');
          onClose();
        }}><Icon name="trash" size={13} /> Delete</button>
      </div>

      {showVersions && (
        <div className="card mt" style={{ padding: 12, boxShadow: 'none' }}>
          <div className="label">Version history</div>
          {p.versions.map((v, i) => (
            <div key={i} className="row" style={{ padding: '8px 4px', cursor: 'default' }}>
              <div className="row-main">
                <div className="row-title" style={{ fontSize: 13 }}>{new Date(v.at).toLocaleString()} {v.note ? `· ${v.note}` : ''}</div>
                <div className="row-sub">{v.body.length} chars</div>
              </div>
              <button className="btn sm" onClick={() => {
                setBody(v.body);
                toast('Old version loaded into editor — press Save to keep it', 'info');
              }}>Load</button>
            </div>
          ))}
        </div>
      )}

      {playOpen && <RequestBuilder prompt={{ ...p, body, name }} providers={providers} onClose={() => setPlayOpen(false)} />}
    </div>
  );
}

function useProviders() {
  const s = useStore();
  return s.doc!.ai.providers;
}

function RequestBuilder({ prompt, providers, onClose }: { prompt: Prompt; providers: AiProvider[]; onClose: () => void }) {
  const s = useStore();
  const [providerId, setProviderId] = useState(providers[0]?.id ?? '');
  const [model, setModel] = useState('');
  const [vars, setVars] = useState<Record<string, string>>({});
  const [testStatus, setTestStatus] = useState<string | null>(null);

  const provider = providers.find((p) => p.id === providerId);
  const filled = prompt.body.replace(/\{\{(\w+)\}\}/g, (_, k: string) => vars[k] ?? `{{${k}}}`);
  const models = s.doc!.ai.models.filter((m) => m.providerId === providerId);

  async function testConnection() {
    if (!provider) return;
    setTestStatus('testing…');
    try {
      const res = await fetch(provider.baseUrl, { method: 'HEAD', mode: 'no-cors' });
      setTestStatus(`reachable (opaque response — no-cors; real status check needs desktop shell). Cache: ${res.type}`);
      pushLog('ai.connection_test', `${provider.name}: opaque ok`);
    } catch (e) {
      setTestStatus(`failed: ${e instanceof Error ? e.message : 'network error'} — desktop shell recommended for real status codes`);
      pushLog('ai.connection_test', `${provider.name}: failed`, 'warn');
    }
  }

  const payload = JSON.stringify({
    model: model || '<model>',
    messages: [{ role: 'user', content: filled }],
    temperature: 0.7,
  }, null, 2);

  return (
    <Modal title="API request builder" subtitle="Draft mode: payload is built locally; executing calls needs the desktop shell (CORS)" onClose={onClose} wide>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label className="label">Provider</label>
          <select className="select" value={providerId} onChange={(e) => setProviderId(e.target.value)}>
            {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            {!providers.length && <option value="">no providers</option>}
          </select></div>
        <div className="field"><label className="label">Model</label>
          <input className="input" list="model-list" value={model} onChange={(e) => setModel(e.target.value)} placeholder="gpt-… / claude-… / llama-…" />
          <datalist id="model-list">{models.map((m) => <option key={m.id} value={m.name} />)}</datalist>
        </div>
      </div>

      {prompt.variables.length > 0 && (
        <>
          <label className="label">Variables</label>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 9, marginBottom: 12 }}>
            {prompt.variables.map((v) => (
              <input key={v} className="input" placeholder={v} value={vars[v] ?? ''}
                onChange={(e) => setVars({ ...vars, [v]: e.target.value })} />
            ))}
          </div>
        </>
      )}

      <label className="label">Request payload (secrets are injected at send-time from the vault, never embedded here)</label>
      <pre className="textarea" style={{ maxHeight: 240, overflow: 'auto' }}>{payload}</pre>

      <div style={{ display: 'flex', gap: 9, alignItems: 'center', marginTop: 12 }}>
        <button className="btn" onClick={() => void copySecret(payload, 'request payload')}><Icon name="copy" size={14} /> Copy payload</button>
        <button className="btn" onClick={() => void testConnection()} disabled={!provider}>
          <Icon name="bolt" size={14} /> Test endpoint (HEAD, no-cors)
        </button>
        <button className="btn primary" disabled
          title="Requires desktop shell: browsers block cross-origin API calls to most AI providers">
          <Icon name="play" size={14} /> Send request (desktop only)
        </button>
      </div>
      {testStatus && <div className="hint">Status: {testStatus}</div>}
      <div className="hint">Honest status: <strong>not executed</strong> — no API call was made from this web app unless Test reported reachability above.</div>
    </Modal>
  );
}

function ProfileEditor({ profile, doc, onClose }: { profile: AiProfile; doc: ReturnType<typeof useStore>['doc'] & object; onClose: () => void }) {
  const [p, setP] = useState(profile);
  return (
    <Modal title="Environment profile" subtitle="Per-project model + parameter sets" onClose={onClose}>
      <div className="field"><label className="label">Name</label>
        <input className="input" value={p.name} onChange={(e) => setP({ ...p, name: e.target.value })} autoFocus /></div>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label className="label">Provider</label>
          <select className="select" value={p.providerId} onChange={(e) => setP({ ...p, providerId: e.target.value })}>
            {doc.ai.providers.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select></div>
        <div className="field"><label className="label">Environment</label>
          <select className="select" value={p.environment} onChange={(e) => setP({ ...p, environment: e.target.value })}>
            {['dev', 'staging', 'prod', 'local'].map((x) => <option key={x}>{x}</option>)}
          </select></div>
      </div>
      <div className="field"><label className="label">Model</label>
        <input className="input" value={p.model} onChange={(e) => setP({ ...p, model: e.target.value })} placeholder="model id" /></div>
      <div className="field"><label className="label">Parameters (JSON)</label>
        <textarea className="textarea" rows={4} value={JSON.stringify(p.params, null, 2)}
          onChange={(e) => { try { setP({ ...p, params: JSON.parse(e.target.value) }); } catch { /* editing */ } }} /></div>
      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={() => {
          commitDoc((d) => {
            const profiles = d.ai.profiles.some((x) => x.id === p.id)
              ? d.ai.profiles.map((x) => (x.id === p.id ? p : x))
              : [...d.ai.profiles, p];
            return { ...d, ai: { ...d.ai, profiles } };
          });
          toast('Profile saved', 'success');
          onClose();
        }}>Save</button>
      </div>
    </Modal>
  );
}
