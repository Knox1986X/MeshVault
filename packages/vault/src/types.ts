// Vault data model — everything here lives INSIDE the encrypted vault document.

export type ItemType =
  | 'login'
  | 'note'
  | 'card'
  | 'identity'
  | 'totp'
  | 'api_key'
  | 'ssh_key'
  | 'certificate'
  | 'backup_codes'
  | 'passkey'
  | 'custom';

export type FieldType =
  | 'text'
  | 'username'
  | 'password'
  | 'secret'
  | 'url'
  | 'email'
  | 'tel'
  | 'date'
  | 'number'
  | 'note'
  | 'totp'
  | 'color';

export interface VaultField {
  id: string;
  label: string;
  type: FieldType;
  value: string;
}

export interface FieldSnapshot {
  at: string;
  title: string;
  fields: VaultField[];
  note?: string;
}

export interface VaultItem {
  id: string;
  safeId: string;
  type: ItemType;
  title: string;
  note?: string;
  tags: string[];
  favorite: boolean;
  fields: VaultField[];
  /** ring buffer of previous states (encrypted with the doc) */
  history: FieldSnapshot[];
  rev: number;
  createdAt: string;
  updatedAt: string;
  /** tombstone for sync + trash */
  deletedAt?: string;
  /** for custom types */
  customTypeId?: string;
}

export interface Safe {
  id: string;
  name: string;
  color: string;
  icon: string;
  /** safes hidden by Travel Mode style profiles (P2) */
  hidden?: boolean;
}

export interface CustomType {
  id: string;
  name: string;
  fields: { label: string; type: FieldType }[];
}

export interface NoteTemplate {
  id: string;
  name: string;
  body: string;
}

export interface Note {
  id: string;
  title: string;
  body: string;
  tags: string[];
  favorite: boolean;
  pinned: boolean;
  archived: boolean;
  rev: number;
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
  history?: { at: string; title: string; body: string }[];
}

export type FolderKind = 'folder' | 'album';

export interface Folder {
  id: string;
  parentId: string | null;
  name: string;
  color: string;
  kind: FolderKind;
  deletedAt?: string;
}

export interface FileVersion {
  id: string;
  at: string;
  size: number;
  sha256: string;
  /** encrypted blob ids (parts), local store references */
  blobIds: string[];
}

export interface VaultFile {
  id: string;
  name: string;
  mime: string;
  size: number;
  folderId: string | null;
  tags: string[];
  favorite: boolean;
  sha256: string;
  versions: FileVersion[];
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
  /** trash retention deadline */
  purgeAfter?: string;
  /** EXIF-ish metadata captured client-side */
  meta?: { width?: number; height?: number; duration?: number; takenAt?: string; camera?: string };
}

// ---- AI vault ----

export interface AiProvider {
  id: string;
  name: string;
  baseUrl: string;
  /** stored as a secret field — never logged */
  apiKeyFieldId?: string;
  docs: string;
  createdAt: string;
}

export interface PromptVersion {
  at: string;
  body: string;
  note?: string;
}

export interface Prompt {
  id: string;
  name: string;
  category: string;
  body: string;
  variables: string[]; // {{var}} names found in body
  versions: PromptVersion[];
  tags: string[];
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
}

export interface AiProfile {
  id: string;
  name: string;
  providerId: string;
  model: string;
  params: Record<string, string | number | boolean>;
  environment: string;
}

export interface AiDoc {
  providers: AiProvider[];
  prompts: Prompt[];
  profiles: AiProfile[];
  models: { id: string; providerId: string; name: string; contextWindow?: number; notes?: string }[];
  keyRotation: { id: string; providerId: string; lastRotatedAt: string; intervalDays: number }[];
}

// ---- Automation (stored encrypted inside the doc) ----

export type TriggerType =
  | 'item.created'
  | 'item.updated'
  | 'item.deleted'
  | 'file.uploaded'
  | 'tag.added'
  | 'vault.unlocked'
  | 'schedule.daily';

export interface AutomationCondition {
  field: 'type' | 'title' | 'tag' | 'safe' | 'mime' | 'size' | 'strength';
  op: 'eq' | 'neq' | 'contains' | 'gt' | 'lt';
  value: string;
}

export interface AutomationAction {
  type:
    | 'addTag'
    | 'removeTag'
    | 'notify'
    | 'createBackup'
    | 'suggestFolder'
    | 'addToSafe'
    | 'requestCategory'
    | 'runAudit';
  params: Record<string, string>;
}

export interface AutomationRule {
  id: string;
  name: string;
  enabled: boolean;
  trigger: TriggerType;
  conditions: AutomationCondition[]; // ALL must match
  actions: AutomationAction[];
  createdAt: string;
}

// ---- Saved searches ----

export interface SavedSearch {
  id: string;
  name: string;
  query: string;
  filters?: Record<string, string>;
  createdAt: string;
}

// ---- Root document ----

export interface VaultDoc {
  schemaVersion: 1;
  rev: number;
  updatedAt: string;
  safes: Safe[];
  items: VaultItem[];
  customTypes: CustomType[];
  noteTemplates: NoteTemplate[];
  notes: Note[];
  folders: Folder[];
  files: VaultFile[];
  ai: AiDoc;
  automation: AutomationRule[];
  savedSearches: SavedSearch[];
}

export interface AuditIssue {
  kind: 'weak' | 'reused' | 'breached' | 'old' | 'empty-secret';
  itemId: string;
  itemTitle: string;
  fieldId?: string;
  fieldLabel?: string;
  detail: string;
  bits?: number;
  count?: number;
}

export interface AuditReport {
  checkedAt: string;
  totalItems: number;
  issues: AuditIssue[];
  counts: { weak: number; reused: number; breached: number; old: number; 'empty-secret': number };
  /** 0..100 derived from real issue counts — no fake score */
  score: number;
}
