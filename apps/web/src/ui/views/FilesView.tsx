import { useEffect, useMemo, useRef, useState } from 'react';
import { useStore, setUi, toast, pushLog, getState } from '../../state/store.ts';
import { commitDoc } from '../../state/session.ts';
import { addFolder, renameFolder, deleteFolder, addTagToItems } from '@vaultx/vault';
import { encryptFileParts, decryptFileParts, addFileMeta, addFileVersion, trashFile, restoreFile, findDuplicates, purgeExpired } from '@vaultx/services';
import { idbSet, idbGet, idbDelete } from '../../state/idb.ts';
import { Icon, Modal, Empty, TYPE_ICONS } from '../common.tsx';
import { formatBytes, timeAgo } from './Dashboard.tsx';

type ViewMode = 'list' | 'grid' | 'gallery';

interface StoredPart {
  blobId: string;
  ct: string; // base64url
  iv: string;
}

export default function FilesView() {
  const s = useStore();
  const doc = s.doc!;
  const [folderId, setFolderId] = useState<string | null>(null);
  const [mode, setMode] = useState<ViewMode>('list');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [uploading, setUploading] = useState<{ name: string; pct: number } | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [showTrash, setShowTrash] = useState(false);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [folderName, setFolderName] = useState('');
  const [tagModal, setTagModal] = useState(false);
  const [tagInput, setTagInput] = useState('');
  const [moveModal, setMoveModal] = useState(false);
  const [dupOpen, setDupOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (s.ui.intent?.kind === 'upload') {
      fileInputRef.current?.click();
      setUi({ intent: null });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [s.ui.intent]);

  const folders = doc.folders;
  const files = useMemo(() => {
    return doc.files
      .filter((f) => (showTrash ? !!f.deletedAt : !f.deletedAt))
      .filter((f) => (folderId ? f.folderId === folderId : true))
      .filter((f) => (!q ? true : f.name.toLowerCase().includes(q.toLowerCase()) || f.tags.some((t) => t.includes(q.toLowerCase()))))
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }, [doc.files, folderId, q, showTrash]);

  const images = files.filter((f) => f.mime.startsWith('image/'));
  const totalBytes = doc.files.filter((f) => !f.deletedAt).reduce((n, f) => n + f.size, 0);

  async function handleFiles(list: FileList | File[]) {
    const arr = Array.from(list);
    if (!arr.length) return;
    const { unlocked } = getState();
    if (!unlocked) return;
    const fileKey = await unlocked.subkey('files');

    for (let i = 0; i < arr.length; i++) {
      const file = arr[i];
      setUploading({ name: file.name, pct: 0 });
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        setUploading({ name: file.name, pct: 20 });
        const sealedId = `pending_${Date.now()}_${i}`;
        const enc = await encryptFileParts(fileKey, sealedId, bytes);
        setUploading({ name: file.name, pct: 60 });
        const stored: StoredPart[] = [];
        for (let pi = 0; pi < enc.parts.length; pi++) {
          const p = enc.parts[pi];
          const record: StoredPart = { blobId: p.blobId, ct: toB64(p.ct), iv: toB64(p.iv) };
          await idbSet('blobs', p.blobId, record);
          await idbSet('kv', `sealed_${p.blobId}`, sealedId); // AAD binding id used at seal time
          stored.push(record);
          setUploading({ name: file.name, pct: 60 + Math.round(((pi + 1) / enc.parts.length) * 35) });
        }
        // meta: use file content hash for dedup; detect existing identical file
        const existing = doc.files.find((f) => !f.deletedAt && f.sha256 === enc.sha256);
        if (existing) {
          toast(`“${file.name}" skipped — identical file already stored (${existing.name})`, 'info');
          pushLog('file.dedup_skipped', file.name);
        } else {
          const meta = file.type.startsWith('image/') ? await imageMeta(file) : undefined;
          commitDoc((d) =>
            addFileMeta(d, {
              name: file.name, mime: file.type || 'application/octet-stream',
              size: enc.size, folderId, sha256: enc.sha256,
              blobIds: stored.map((p) => p.blobId), meta,
            }).doc,
          );
          pushLog('file.uploaded', file.name);
        }
      } catch (err) {
        console.error(err);
        toast(`Upload failed: ${file.name}`, 'error');
        pushLog('file.upload_failed', file.name, 'error');
      }
    }
    setUploading(null);
    if (arr.length === 1) toast('File encrypted & stored', 'success');
    else toast(`${arr.length} files processed`, 'success');
  }

  async function download(fileId: string) {
    const f = doc.files.find((x) => x.id === fileId);
    if (!f || !f.versions.length) return;
    const { unlocked } = getState();
    if (!unlocked) return;
    const fileKey = await unlocked.subkey('files');
    const version = f.versions[f.versions.length - 1];
    const parts: { ct: Uint8Array; iv: Uint8Array }[] = [];
    for (const blobId of version.blobIds) {
      const rec = await idbGet<StoredPart>('blobs', blobId);
      if (!rec) { toast('Blob missing from local store', 'error'); return; }
      parts.push({ ct: fromB64(rec.ct), iv: fromB64(rec.iv) });
    }
    try {
      const sealedId = await idbGet<string>('kv', `sealed_${version.blobIds[0]}`);
      const plain = await decryptFileParts(fileKey, sealedId ?? f.id, parts, parts.length);
      const blob = new Blob([plain as BlobPart], { type: f.mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = f.name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      pushLog('file.downloaded', f.name);
    } catch (err) {
      // fallback: try sealedId stored with meta
      console.error(err);
      toast('Decryption failed — file integrity error', 'error');
    }
  }

  function previewUrl(fileId: string): string | null {
    const f = doc.files.find((x) => x.id === fileId);
    if (!f) return null;
    setPreview(fileId);
    return null;
  }

  const selectedFiles = files.filter((f) => selected.has(f.id));
  const duplicates = findDuplicates(doc.files);

  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(e) => { e.preventDefault(); setDragOver(false); void handleFiles(e.dataTransfer.files); }}
    >
      <div className="toolbar">
        <input className="input" style={{ maxWidth: 240 }} placeholder="Search files…" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="seg">
          {(['list', 'grid', 'gallery'] as const).map((m) => (
            <button key={m} className={mode === m ? 'on' : ''} onClick={() => setMode(m)} title={m}>
              <Icon name={m === 'list' ? 'list' : m === 'grid' ? 'grid' : 'image'} size={13} />
            </button>
          ))}
        </div>
        <button className={`btn sm${showTrash ? ' primary' : ''}`} onClick={() => setShowTrash(!showTrash)}>
          <Icon name="trash" size={13} /> {showTrash ? 'Back' : 'Trash'}
        </button>
        <button className="btn sm" onClick={() => setDupOpen(true)} disabled={duplicates.length === 0}>
          <Icon name="copy" size={13} /> Duplicates{duplicates.length ? ` (${duplicates.length})` : ''}
        </button>
        <div className="spacer" />
        <span className="small faint">{files.length} files · {formatBytes(totalBytes)} encrypted</span>
        <button className="btn primary sm" onClick={() => fileInputRef.current?.click()}>
          <Icon name="upload" size={13} /> Upload
        </button>
        <input ref={fileInputRef} type="file" multiple style={{ display: 'none' }} onChange={(e) => { if (e.target.files) void handleFiles(e.target.files); e.target.value = ''; }} />
      </div>

      {selected.size > 0 && (
        <div className="card pad mb" style={{ padding: 10, display: 'flex', gap: 8, alignItems: 'center' }}>
          <span className="small">{selected.size} selected</span>
          <button className="btn sm" onClick={() => setTagModal(true)}><Icon name="tag" size={13} /> Tag</button>
          <button className="btn sm" onClick={() => setMoveModal(true)}><Icon name="folder" size={13} /> Move</button>
          <button className="btn danger sm" onClick={() => {
            for (const id of selected) commitDoc((d) => trashFile(d, id));
            pushLog('file.trashed', `${selected.size} files`, 'warn');
            toast(`${selected.size} moved to trash`, 'info');
            setSelected(new Set());
          }}><Icon name="trash" size={13} /> Trash</button>
          <button className="btn ghost sm" onClick={() => setSelected(new Set())}>Clear</button>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '210px 1fr', gap: 16, alignItems: 'start' }}>
        <div className="card" style={{ padding: 10 }}>
          <div className="label" style={{ padding: '4px 6px' }}>Folders</div>
          <div className={`tree-item${folderId === null && !showTrash ? ' active' : ''}`} onClick={() => { setFolderId(null); setShowTrash(false); }}>
            <Icon name="grid" size={14} /> All files
          </div>
          {folders.map((f) => (
            <div key={f.id} className={`tree-item${folderId === f.id ? ' active' : ''}`} style={{ paddingLeft: f.parentId === 'root' ? 9 : 24 }}
              onClick={() => { setFolderId(f.id); setShowTrash(false); }}>
              <Icon name={f.kind === 'album' ? 'image' : 'folder'} size={14} />
              <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f.name}</span>
              {f.id !== 'root' && (
                <button className="btn ghost icon sm" title="Delete folder" onClick={(e) => {
                  e.stopPropagation();
                  try { commitDoc((d) => deleteFolder(d, f.id)); toast('Folder deleted (files moved to root)', 'info'); }
                  catch (err) { toast(err instanceof Error ? err.message : 'Cannot delete', 'error'); }
                }}><Icon name="x" size={11} /></button>
              )}
            </div>
          ))}
          <button className="btn ghost sm" style={{ width: '100%', marginTop: 8, justifyContent: 'center' }} onClick={() => setNewFolderOpen(true)}>
            <Icon name="plus" size={13} /> New folder
          </button>
          <div style={{ borderTop: '1px solid var(--border)', marginTop: 10, paddingTop: 10 }}>
            <div className="label" style={{ padding: '0 6px' }}>Storage</div>
            <div className="small faint" style={{ padding: '0 6px', lineHeight: 1.7 }}>
              {doc.files.filter((f) => !f.deletedAt).length} active<br />
              {doc.files.filter((f) => f.deletedAt).length} in trash<br />
              {duplicates.length} duplicate group(s)
            </div>
          </div>
        </div>

        <div>
          <div className={`dropzone mb${dragOver ? ' over' : ''}`} onClick={() => fileInputRef.current?.click()}>
            <Icon name="upload" size={20} />
            <div style={{ marginTop: 6, fontWeight: 600 }}>Drop files here or click to upload</div>
            <div className="small faint" style={{ marginTop: 4 }}>Chunked AES-256-GCM · SHA-256 dedup · multi-part integrity</div>
          </div>

          {uploading && (
            <div className="card pad mb" style={{ padding: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }} className="small">
                <span>Encrypting & storing “{uploading.name}”…</span><span>{uploading.pct}%</span>
              </div>
              <div className="progress"><div style={{ width: `${uploading.pct}%` }} /></div>
            </div>
          )}

          {mode === 'gallery' ? (
            <div className="gallery">
              {images.map((f) => (
                <div key={f.id} className="gallery-item" onClick={() => previewUrl(f.id)}>
                  <FileThumb file={f} />
                  <div className="cap">{f.name}</div>
                </div>
              ))}
              {!images.length && <Empty icon="image" title="No images">Upload photos to see the gallery view.</Empty>}
            </div>
          ) : mode === 'grid' ? (
            <div className="gallery">
              {files.map((f) => (
                <div key={f.id} className="gallery-item" style={{ aspectRatio: '4/3' }}
                  onClick={() => (f.mime.startsWith('image/') ? previewUrl(f.id) : void download(f.id))}>
                  <div style={{ display: 'grid', placeItems: 'center', height: '100%', color: 'var(--text-faint)' }}>
                    <Icon name={TYPE_ICONS[f.mime.startsWith('image/') ? 'album' : 'file'] ?? 'file'} size={28} />
                  </div>
                  <div className="cap">{f.name}</div>
                </div>
              ))}
              {!files.length && <Empty icon="file" title="No files">Upload documents, photos or videos.</Empty>}
            </div>
          ) : (
            <div className="card" style={{ overflow: 'hidden' }}>
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 34 }}>
                      <input type="checkbox" checked={selected.size === files.length && files.length > 0}
                        onChange={(e) => setSelected(e.target.checked ? new Set(files.map((f) => f.id)) : new Set())} />
                    </th>
                    <th>Name</th><th style={{ width: 90 }}>Size</th><th style={{ width: 90 }}>Versions</th><th style={{ width: 110 }}>Updated</th><th style={{ width: 150 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((f) => (
                    <tr key={f.id} style={{ background: selected.has(f.id) ? 'var(--accent-soft)' : undefined }}>
                      <td><input type="checkbox" checked={selected.has(f.id)}
                        onChange={(e) => { const n = new Set(selected); e.target.checked ? n.add(f.id) : n.delete(f.id); setSelected(n); }} /></td>
                      <td>
                        <div style={{ display: 'flex', gap: 9, alignItems: 'center' }}>
                          <Icon name={f.mime.startsWith('image/') ? 'image' : f.mime.startsWith('video/') ? 'play' : f.mime.startsWith('audio/') ? 'log' : 'file'} size={15} />
                          <div>
                            <div style={{ fontWeight: 570, fontSize: 13.4 }}>{f.name}</div>
                            <div className="faint" style={{ fontSize: 11.5 }}>{f.mime}{f.tags.length ? ` · ${f.tags.map((t) => '#' + t).join(' ')}` : ''}</div>
                          </div>
                        </div>
                      </td>
                      <td className="dim small">{formatBytes(f.size)}</td>
                      <td className="dim small">{f.versions.length}</td>
                      <td className="faint small">{timeAgo(f.updatedAt)}</td>
                      <td>
                        <div style={{ display: 'flex', gap: 5, justifyContent: 'flex-end' }}>
                          {f.mime.startsWith('image/') || f.mime.startsWith('video/') || f.mime.startsWith('text/') || f.mime === 'application/pdf' ? (
                            <button className="btn ghost icon sm" title="Preview" onClick={() => previewUrl(f.id)}><Icon name="eye" size={14} /></button>
                          ) : null}
                          <button className="btn ghost icon sm" title="Download" onClick={() => void download(f.id)}><Icon name="download" size={14} /></button>
                          <button className="btn ghost icon sm" title={f.favorite ? 'Unfavorite' : 'Favorite'}
                            onClick={() => commitDoc((d) => ({ ...d, files: d.files.map((x) => x.id === f.id ? { ...x, favorite: !x.favorite } : x), rev: d.rev + 1, updatedAt: new Date().toISOString() }))}>
                            <Icon name="star" size={14} style={{ color: f.favorite ? 'var(--warn)' : undefined }} />
                          </button>
                          {showTrash ? (
                            <button className="btn ghost icon sm" title="Restore" onClick={() => { commitDoc((d) => restoreFile(d, f.id)); toast('Restored', 'success'); }}>
                              <Icon name="refresh" size={14} />
                            </button>
                          ) : (
                            <button className="btn ghost icon sm" title="Trash" onClick={() => { commitDoc((d) => trashFile(d, f.id)); pushLog('file.trashed', f.name, 'warn'); }}>
                              <Icon name="trash" size={14} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {!files.length && (
                    <tr><td colSpan={6}><Empty icon="folder" title={showTrash ? 'Trash is empty' : 'No files here'}>
                      {showTrash ? 'Trashed files are kept for 30 days before purge.' : 'Drag & drop or click Upload — everything is encrypted client-side.'}
                    </Empty></td></tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {showTrash && (
            <div className="mt" style={{ display: 'flex', gap: 10 }}>
              <button className="btn sm" onClick={() => {
                const { doc: next, purged } = purgeExpired(doc);
                if (purged.length) {
                  commitDoc(() => next);
                  for (const f of purged) for (const v of f.versions) for (const b of v.blobIds) { void idbDelete('blobs', b); void idbDelete('kv', `sealed_${b}`); }
                  toast(`${purged.length} expired file(s) purged`, 'info');
                } else toast('Nothing expired yet — retention is 30 days', 'info');
              }}>
                <Icon name="trash" size={13} /> Purge expired (30d retention)
              </button>
            </div>
          )}
        </div>
      </div>

      {preview && <PreviewModal fileId={preview} onClose={() => setPreview(null)} />}
      {newFolderOpen && (
        <Modal title="New folder" onClose={() => setNewFolderOpen(false)}>
          <label className="label">Name</label>
          <input className="input" value={folderName} onChange={(e) => setFolderName(e.target.value)} autoFocus placeholder="Documents" />
          <label className="checkbox-row mt">
            <input type="checkbox" onChange={(e) => setFolderName(e.target.checked ? '📷 Photos' : folderName)} /> Create as photo album
          </label>
          <div className="modal-actions">
            <button className="btn" onClick={() => setNewFolderOpen(false)}>Cancel</button>
            <button className="btn primary" onClick={() => {
              if (!folderName.trim()) return;
              const isAlbum = folderName.startsWith('📷');
              commitDoc((d) => addFolder(d, folderName.trim(), folderId ?? 'root', isAlbum ? 'album' : 'folder').doc);
              setFolderName(''); setNewFolderOpen(false);
              toast('Folder created', 'success');
            }}>Create</button>
          </div>
        </Modal>
      )}
      {tagModal && (
        <Modal title={`Tag ${selected.size} file(s)`} onClose={() => setTagModal(false)}>
          <label className="label">Tags (comma separated)</label>
          <input className="input" value={tagInput} onChange={(e) => setTagInput(e.target.value)} autoFocus placeholder="vacation,2026" />
          <div className="modal-actions">
            <button className="btn" onClick={() => setTagModal(false)}>Cancel</button>
            <button className="btn primary" onClick={() => {
              const tags = tagInput.split(',').map((t) => t.trim()).filter(Boolean);
              commitDoc((d) => {
                let next = d;
                for (const id of selected) {
                  const f = next.files.find((x) => x.id === id);
                  if (f) next = { ...next, files: next.files.map((x) => x.id === id ? { ...x, tags: [...new Set([...x.tags, ...tags])] } : x) };
                }
                return { ...next, rev: next.rev + 1, updatedAt: new Date().toISOString() };
              });
              setTagInput(''); setTagModal(false); setSelected(new Set());
              toast('Tags applied', 'success');
            }}>Apply</button>
          </div>
        </Modal>
      )}
      {moveModal && (
        <Modal title={`Move ${selected.size} file(s)`} onClose={() => setMoveModal(false)}>
          <div className="list">
            {folders.map((f) => (
              <div key={f.id} className="row" onClick={() => {
                commitDoc((d) => {
                  const next = { ...d, files: d.files.map((x) => selected.has(x.id) ? { ...x, folderId: f.id } : x) };
                  return { ...next, rev: next.rev + 1, updatedAt: new Date().toISOString() };
                });
                setMoveModal(false); setSelected(new Set());
                toast(`Moved to ${f.name}`, 'success');
              }}>
                <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name={f.kind === 'album' ? 'image' : 'folder'} size={14} /></div>
                <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>{f.name}</div></div>
              </div>
            ))}
          </div>
        </Modal>
      )}
      {dupOpen && (
        <Modal title="Duplicate files" subtitle="Grouped by SHA-256 content hash (local index — never sent anywhere)" onClose={() => setDupOpen(false)} wide>
          <div className="list">
            {duplicates.map((g) => (
              <div key={g.sha256} className="card pad mb" style={{ padding: 12, boxShadow: 'none' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                  <span className="mono small faint">{g.sha256.slice(0, 16)}…</span>
                  <span className="badge warn">{g.files.length} copies · {formatBytes((g.files.length - 1) * g.files[0].size)} reclaimable</span>
                </div>
                {g.files.map((f) => (
                  <div key={f.id} className="row" style={{ padding: '7px 4px' }}>
                    <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>{f.name}</div>
                      <div className="row-sub">{formatBytes(f.size)} · {timeAgo(f.createdAt)}</div></div>
                    <button className="btn danger sm" onClick={() => { commitDoc((d) => trashFile(d, f.id)); toast('Moved to trash', 'info'); }}>
                      Trash this
                    </button>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </Modal>
      )}
    </div>
  );
}

async function imageMeta(file: File): Promise<{ width?: number; height?: number; takenAt?: string }> {
  try {
    const bmp = await createImageBitmap(file);
    const meta = { width: bmp.width, height: bmp.height, takenAt: new Date(file.lastModified).toISOString() };
    bmp.close();
    return meta;
  } catch {
    return { takenAt: new Date(file.lastModified).toISOString() };
  }
}

function FileThumb({ file }: { file: { id: string; name: string; mime: string } }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    let revoked: string | null = null;
    let alive = true;
    (async () => {
      const { unlocked } = getState();
      if (!unlocked || !file.mime.startsWith('image/')) return;
      const fileKey = await unlocked.subkey('files');
      const { doc } = getState();
      const f = doc?.files.find((x) => x.id === file.id);
      if (!f || !f.versions.length) return;
      const parts: { ct: Uint8Array; iv: Uint8Array }[] = [];
      for (const blobId of f.versions[f.versions.length - 1].blobIds) {
        const rec = await idbGet<StoredPart>('blobs', blobId);
        if (!rec) return;
        parts.push({ ct: fromB64(rec.ct), iv: fromB64(rec.iv) });
      }
      try {
        // sealing id was recorded per blob in blobIds only; AAD uses pending id stored in companion key
        const sealedId = await idbGet<string>('kv', `sealed_${f.versions[f.versions.length - 1].blobIds[0]}`);
        const plain = await decryptFileParts(fileKey, sealedId ?? f.id, parts, parts.length);
        if (!alive) return;
        const blob = new Blob([plain as BlobPart], { type: file.mime });
        revoked = URL.createObjectURL(blob);
        setUrl(revoked);
      } catch { /* placeholder */ }
    })();
    return () => { alive = false; if (revoked) URL.revokeObjectURL(revoked); };
  }, [file.id, file.mime]);
  if (url) return <img src={url} alt={file.name} />;
  return <div style={{ display: 'grid', placeItems: 'center', height: '100%', color: 'var(--text-faint)' }}><Icon name="image" size={22} /></div>;
}

function PreviewModal({ fileId, onClose }: { fileId: string; onClose: () => void }) {
  const s = useStore();
  const f = s.doc!.files.find((x) => x.id === fileId);
  const [url, setUrl] = useState<string | null>(null);
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let revoked: string | null = null;
    let alive = true;
    (async () => {
      if (!f) return;
      const { unlocked } = getState();
      if (!unlocked) return;
      const fileKey = await unlocked.subkey('files');
      const version = f.versions[f.versions.length - 1];
      const parts: { ct: Uint8Array; iv: Uint8Array }[] = [];
      for (const blobId of version.blobIds) {
        const rec = await idbGet<StoredPart>('blobs', blobId);
        if (!rec) { setErr('Blob missing'); return; }
        parts.push({ ct: fromB64(rec.ct), iv: fromB64(rec.iv) });
      }
      try {
        const sealedId = await idbGet<string>('kv', `sealed_${version.blobIds[0]}`);
        const plain = await decryptFileParts(fileKey, sealedId ?? f.id, parts, parts.length);
        if (!alive) return;
        if (f.mime.startsWith('text/') || f.mime === 'application/json') {
          setText(new TextDecoder().decode(plain));
        } else {
          const blob = new Blob([plain as BlobPart], { type: f.mime });
          revoked = URL.createObjectURL(blob);
          setUrl(revoked);
        }
      } catch (e) {
        if (alive) setErr(e instanceof Error ? e.message : 'decrypt failed');
      }
    })();
    return () => { alive = false; if (revoked) URL.revokeObjectURL(revoked); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileId]);

  if (!f) return null;
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal wide">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div>
            <div className="modal-title">{f.name}</div>
            <div className="modal-sub">{f.mime} · {formatBytes(f.size)} · {f.versions.length} version(s)</div>
          </div>
          <button className="btn ghost icon" onClick={onClose}><Icon name="x" /></button>
        </div>
        {err && <div className="warn-box">{err}</div>}
        {!err && !url && text === null && <div className="skeleton" style={{ height: 320 }} />}
        {url && f.mime.startsWith('image/') && <img src={url} alt={f.name} style={{ maxWidth: '100%', maxHeight: '60vh', borderRadius: 10, display: 'block', margin: '0 auto' }} />}
        {url && f.mime.startsWith('video/') && <video src={url} controls style={{ maxWidth: '100%', maxHeight: '60vh', display: 'block', margin: '0 auto' }} />}
        {url && f.mime.startsWith('audio/') && <audio src={url} controls style={{ width: '100%' }} />}
        {url && f.mime === 'application/pdf' && <iframe src={url} title={f.name} style={{ width: '100%', height: '60vh', border: 'none', borderRadius: 10 }} />}
        {text !== null && <pre className="textarea" style={{ maxHeight: '55vh', overflow: 'auto' }}>{text.slice(0, 100_000)}</pre>}
        <div className="modal-actions">
          <button className="btn" onClick={onClose}>Close</button>
          <button className="btn primary" onClick={() => {
            const a = document.createElement('a');
            a.href = url ?? '#';
            a.download = f.name;
            a.click();
          }} disabled={!url}><Icon name="download" size={14} /> Download</button>
        </div>
      </div>
    </div>
  );
}

// base64url helpers for blob storage
export function toB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}
export function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export { addTagToItems, renameFolder, addFileVersion };
