import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import {
  externalizeDataUrlsInObject,
  readJsonSafe as readSafeJson,
  writeJsonAtomicSync,
} from '../utils/safeJsonStore';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Resolve strictly to backend/users_data/
const USERS_DATA_ROOT = path.resolve(__dirname, '../users_data');

export type ConnectionLifecycleStatus = 'Created' | 'Connected' | 'Disconnected / Archived';

export interface StoredProfileConnection {
  id: string;
  platform: string;
  displayName: string;
  handle: string;
  externalId?: string;
  accountType?: string;
  enabled: boolean;
  autoSync: boolean;
  oauthLinked?: boolean;
  photoURL?: string;
  keyHint?: string;
  studioName?: string;
  feedUrl?: string;
  connectionStatus: ConnectionLifecycleStatus;
  connectedAt: string;
  updatedAt: string;
  disconnectedAt?: string;
}

export interface StoredMediaEntry {
  id: string;
  kind: 'video' | 'post' | 'blog' | 'carousel' | 'app' | 'game' | 'website' | 'seo' | 'audio' | 'other';
  title: string;
  summary?: string;
  platform?: string;
  createdAt: string;
}

export interface StoredSessionEntry {
  sessionId: string;
  startedAt: string;
  lastSeenAt: string;
  durationMinutes: number;
  email?: string;
  displayName?: string;
  photoURL?: string;
  userAgent?: string;
}

export interface UserSessionLogsFile {
  userId: string;
  email?: string;
  displayName?: string;
  photoURL?: string;
  firstSeenAt: string;
  lastSeenAt: string;
  totalDurationMinutes: number;
  sessions: StoredSessionEntry[];
}

export interface UserConnectionsFile {
  userId: string;
  updatedAt: string;
  active: StoredProfileConnection[];
  archived: StoredProfileConnection[];
}

export interface UserMediaFile {
  userId: string;
  updatedAt: string;
  items: StoredMediaEntry[];
  counts: {
    videos: number;
    posts: number;
    apps: number;
    games: number;
    websites: number;
    other: number;
  };
}

export interface AdminUserFolderSummary {
  userId: string;
  email: string;
  displayName: string;
  photoURL?: string;
  firstSeenAt: string;
  lastSeenAt: string;
  totalDurationMinutes: number;
  sessionCount: number;
  activeConnectionsCount: number;
  archivedConnectionsCount: number;
  mediaCounts: UserMediaFile['counts'];
  totalCreations: number;
  connections: UserConnectionsFile;
  media: UserMediaFile;
  sessions: UserSessionLogsFile;
}

/**
 * Strictly sanitize user ID to prevent any path traversal or unsafe filesystem names.
 */
export function sanitizeUserId(raw: string | undefined | null): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '')
    .slice(0, 64);
  return cleaned || 'guest';
}

function getSafeUserDir(rawUid: string): { uid: string; dir: string } {
  const uid = sanitizeUserId(rawUid);
  fs.mkdirSync(USERS_DATA_ROOT, { recursive: true });
  const resolved = path.resolve(USERS_DATA_ROOT, uid);
  const expectedPrefix = USERS_DATA_ROOT + path.sep;
  if (resolved !== USERS_DATA_ROOT && !resolved.startsWith(expectedPrefix)) {
    throw new Error('Invalid user directory path.');
  }
  fs.mkdirSync(resolved, { recursive: true });
  return { uid, dir: resolved };
}

function readJsonSafe<T>(filePath: string, fallback: T): T {
  return readSafeJson<T>(filePath, fallback);
}

function writeJsonAtomic(filePath: string, data: unknown): void {
  const safeData =
    filePath.endsWith('created_media.json')
      ? externalizeDataUrlsInObject(data, 'media', 'media')
      : data;
  writeJsonAtomicSync(filePath, safeData);
}

function ensureUserFiles(rawUid: string): {
  uid: string;
  dir: string;
  connectionsPath: string;
  mediaPath: string;
  sessionsPath: string;
} {
  const { uid, dir } = getSafeUserDir(rawUid);
  const connectionsPath = path.join(dir, 'profile_connections.json');
  const mediaPath = path.join(dir, 'created_media.json');
  const sessionsPath = path.join(dir, 'session_logs.json');
  const now = new Date().toISOString();

  if (!fs.existsSync(connectionsPath)) {
    const init: UserConnectionsFile = { userId: uid, updatedAt: now, active: [], archived: [] };
    writeJsonAtomic(connectionsPath, init);
  }
  if (!fs.existsSync(mediaPath)) {
    const init: UserMediaFile = {
      userId: uid,
      updatedAt: now,
      items: [],
      counts: { videos: 0, posts: 0, apps: 0, games: 0, websites: 0, other: 0 },
    };
    writeJsonAtomic(mediaPath, init);
  }
  if (!fs.existsSync(sessionsPath)) {
    const init: UserSessionLogsFile = {
      userId: uid,
      firstSeenAt: now,
      lastSeenAt: now,
      totalDurationMinutes: 0,
      sessions: [],
    };
    writeJsonAtomic(sessionsPath, init);
  }

  return { uid, dir, connectionsPath, mediaPath, sessionsPath };
}

function stripSecrets(value: unknown, maxLen = 240): string {
  return String(value || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLen);
}

export function recordSessionHeartbeat(params: {
  uid: string;
  sessionId?: string;
  email?: string;
  displayName?: string;
  photoURL?: string;
  userAgent?: string;
}): UserSessionLogsFile {
  const { uid, sessionsPath } = ensureUserFiles(params.uid);
  const now = new Date();
  const nowIso = now.toISOString();
  const data = readJsonSafe<UserSessionLogsFile>(sessionsPath, {
    userId: uid,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    totalDurationMinutes: 0,
    sessions: [],
  });

  const cleanEmail = params.email ? stripSecrets(params.email, 160) : data.email;
  const cleanName = params.displayName ? stripSecrets(params.displayName, 120) : data.displayName;
  const cleanPhoto = params.photoURL && /^https?:\/\//i.test(params.photoURL)
    ? params.photoURL.slice(0, 500)
    : data.photoURL;

  const sid = stripSecrets(params.sessionId, 80) || `sess_${nowIso.slice(0, 10)}`;
  let existing = data.sessions.find((s) => s.sessionId === sid);

  if (!existing) {
    existing = {
      sessionId: sid,
      startedAt: nowIso,
      lastSeenAt: nowIso,
      durationMinutes: 1,
      email: cleanEmail,
      displayName: cleanName,
      photoURL: cleanPhoto,
      userAgent: params.userAgent ? stripSecrets(params.userAgent, 180) : undefined,
    };
    data.sessions.unshift(existing);
    if (data.sessions.length > 200) data.sessions = data.sessions.slice(0, 200);
  } else {
    existing.lastSeenAt = nowIso;
    const startMs = Date.parse(existing.startedAt);
    const diffMin = Number.isFinite(startMs)
      ? Math.max(1, Math.round((now.getTime() - startMs) / 60000))
      : existing.durationMinutes + 1;
    existing.durationMinutes = diffMin;
    if (cleanEmail) existing.email = cleanEmail;
    if (cleanName) existing.displayName = cleanName;
    if (cleanPhoto) existing.photoURL = cleanPhoto;
  }

  data.email = cleanEmail;
  data.displayName = cleanName;
  data.photoURL = cleanPhoto;
  data.lastSeenAt = nowIso;
  data.totalDurationMinutes = data.sessions.reduce((acc, s) => acc + Math.max(0, s.durationMinutes || 0), 0);

  writeJsonAtomic(sessionsPath, data);
  return data;
}

export function syncUserConnections(params: {
  uid: string;
  connections: Array<Partial<StoredProfileConnection> & { id: string; platform: string }>;
}): UserConnectionsFile {
  const { uid, connectionsPath } = ensureUserFiles(params.uid);
  const nowIso = new Date().toISOString();
  const current = readJsonSafe<UserConnectionsFile>(connectionsPath, {
    userId: uid,
    updatedAt: nowIso,
    active: [],
    archived: [],
  });

  const existingById = new Map<string, StoredProfileConnection>();
  for (const c of current.active) existingById.set(c.id, c);

  const normalizedActive: StoredProfileConnection[] = params.connections
    .slice(0, 120)
    .map((item) => {
      const id = stripSecrets(item.id, 120) || `conn_${crypto.randomBytes(4).toString('hex')}`;
      const prev = existingById.get(id);
      const status: ConnectionLifecycleStatus =
        item.connectionStatus === 'Created' || item.connectionStatus === 'Connected'
          ? item.connectionStatus
          : prev?.connectionStatus === 'Created'
            ? 'Created'
            : 'Connected';

      return {
        id,
        platform: stripSecrets(item.platform, 40),
        displayName: stripSecrets(item.displayName || item.handle || item.platform, 120),
        handle: stripSecrets(item.handle || '', 160),
        externalId: item.externalId ? stripSecrets(item.externalId, 140) : undefined,
        accountType: item.accountType ? stripSecrets(item.accountType, 80) : undefined,
        enabled: item.enabled !== false,
        autoSync: Boolean(item.autoSync),
        oauthLinked: Boolean(item.oauthLinked),
        photoURL: item.photoURL && /^https?:\/\//i.test(item.photoURL) ? item.photoURL.slice(0, 500) : undefined,
        keyHint: item.keyHint ? stripSecrets(item.keyHint, 40) : undefined,
        studioName: item.studioName ? stripSecrets(item.studioName, 120) : undefined,
        feedUrl: item.feedUrl ? stripSecrets(item.feedUrl, 400) : undefined,
        connectionStatus: status,
        connectedAt: prev?.connectedAt || item.connectedAt || nowIso,
        updatedAt: nowIso,
      };
    });

  // Automatically archive any previously active item that disappeared during sync
  const incomingIds = new Set(normalizedActive.map((c) => c.id));
  for (const prev of current.active) {
    if (!incomingIds.has(prev.id)) {
      const alreadyArchived = current.archived.some((a) => a.id === prev.id);
      if (!alreadyArchived) {
        current.archived.unshift({
          ...prev,
          enabled: false,
          connectionStatus: 'Disconnected / Archived',
          disconnectedAt: nowIso,
          updatedAt: nowIso,
        });
      }
    }
  }

  const next: UserConnectionsFile = {
    userId: uid,
    updatedAt: nowIso,
    active: normalizedActive,
    archived: current.archived.slice(0, 300),
  };

  writeJsonAtomic(connectionsPath, next);
  return next;
}

export function archiveDisconnectedConnection(params: {
  uid: string;
  accountId: string;
  snapshot?: Partial<StoredProfileConnection>;
}): UserConnectionsFile {
  const { uid, connectionsPath } = ensureUserFiles(params.uid);
  const nowIso = new Date().toISOString();
  const current = readJsonSafe<UserConnectionsFile>(connectionsPath, {
    userId: uid,
    updatedAt: nowIso,
    active: [],
    archived: [],
  });

  const targetId = stripSecrets(params.accountId, 120);
  const found = current.active.find((c) => c.id === targetId);
  current.active = current.active.filter((c) => c.id !== targetId);

  const archivedEntry: StoredProfileConnection = found
    ? {
        ...found,
        enabled: false,
        connectionStatus: 'Disconnected / Archived',
        disconnectedAt: nowIso,
        updatedAt: nowIso,
      }
    : {
        id: targetId || `arch_${crypto.randomBytes(4).toString('hex')}`,
        platform: stripSecrets(params.snapshot?.platform || 'unknown', 40),
        displayName: stripSecrets(params.snapshot?.displayName || 'Disconnected Profile', 120),
        handle: stripSecrets(params.snapshot?.handle || '', 160),
        externalId: params.snapshot?.externalId ? stripSecrets(params.snapshot.externalId, 140) : undefined,
        accountType: params.snapshot?.accountType ? stripSecrets(params.snapshot.accountType, 80) : undefined,
        enabled: false,
        autoSync: false,
        oauthLinked: Boolean(params.snapshot?.oauthLinked),
        photoURL:
          params.snapshot?.photoURL && /^https?:\/\//i.test(params.snapshot.photoURL)
            ? params.snapshot.photoURL.slice(0, 500)
            : undefined,
        keyHint: params.snapshot?.keyHint ? stripSecrets(params.snapshot.keyHint, 40) : undefined,
        connectionStatus: 'Disconnected / Archived',
        connectedAt: params.snapshot?.connectedAt || nowIso,
        updatedAt: nowIso,
        disconnectedAt: nowIso,
      };

  current.archived = [archivedEntry, ...current.archived.filter((a) => a.id !== archivedEntry.id)].slice(0, 300);
  current.updatedAt = nowIso;

  writeJsonAtomic(connectionsPath, current);
  return current;
}

export function logUserMediaCreation(params: {
  uid: string;
  kind: StoredMediaEntry['kind'];
  title: string;
  summary?: string;
  platform?: string;
  entryId?: string;
}): UserMediaFile {
  const { uid, mediaPath } = ensureUserFiles(params.uid);
  const nowIso = new Date().toISOString();
  const current = readJsonSafe<UserMediaFile>(mediaPath, {
    userId: uid,
    updatedAt: nowIso,
    items: [],
    counts: { videos: 0, posts: 0, apps: 0, games: 0, websites: 0, other: 0 },
  });

  const allowedKinds: StoredMediaEntry['kind'][] = [
    'video',
    'post',
    'blog',
    'carousel',
    'app',
    'game',
    'website',
    'seo',
    'audio',
    'other',
  ];
  const safeKind = allowedKinds.includes(params.kind) ? params.kind : 'other';

  const entry: StoredMediaEntry = {
    id: stripSecrets(params.entryId, 100) || `media_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    kind: safeKind,
    title: stripSecrets(params.title || 'Untitled Creation', 180),
    summary: params.summary ? stripSecrets(params.summary, 360) : undefined,
    platform: params.platform ? stripSecrets(params.platform, 60) : undefined,
    createdAt: nowIso,
  };

  current.items = [entry, ...current.items.filter((i) => i.id !== entry.id)].slice(0, 500);
  const counts = { videos: 0, posts: 0, apps: 0, games: 0, websites: 0, other: 0 };
  for (const item of current.items) {
    if (item.kind === 'video') counts.videos++;
    else if (item.kind === 'post' || item.kind === 'blog' || item.kind === 'carousel') counts.posts++;
    else if (item.kind === 'app') counts.apps++;
    else if (item.kind === 'game') counts.games++;
    else if (item.kind === 'website') counts.websites++;
    else counts.other++;
  }
  current.counts = counts;
  current.updatedAt = nowIso;

  writeJsonAtomic(mediaPath, current);
  return current;
}

/**
 * Smart Uptodown Developer Profile auto-provisioning:
 * - If an Uptodown profile already exists matching the user's Google email/externalId -> links with badge "Connected"
 * - Otherwise -> auto-creates a developer profile using Profile Name, Photo, App Name & App Logo and returns badge "Created"
 */
export function uptodownSmartConnect(params: {
  uid: string;
  email: string;
  displayName?: string;
  photoURL?: string;
  appName?: string;
  appLogoUrl?: string;
}): {
  status: 'Created' | 'Connected';
  profile: StoredProfileConnection;
  message: string;
} {
  const { uid, connectionsPath } = ensureUserFiles(params.uid);
  const nowIso = new Date().toISOString();
  const cleanEmail = stripSecrets(params.email, 160).toLowerCase();
  const safeName = stripSecrets(params.displayName || cleanEmail.split('@')[0] || 'Flame Creator', 100);
  const safeAppName = stripSecrets(params.appName || 'Flame Auto Post', 100);
  const safePhoto =
    (params.photoURL && /^https?:\/\//i.test(params.photoURL) && params.photoURL.slice(0, 500)) ||
    (params.appLogoUrl && /^https?:\/\//i.test(params.appLogoUrl) && params.appLogoUrl.slice(0, 500)) ||
    undefined;

  const current = readJsonSafe<UserConnectionsFile>(connectionsPath, {
    userId: uid,
    updatedAt: nowIso,
    active: [],
    archived: [],
  });

  const slug = safeName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32) || 'creator';

  // Check if an existing Uptodown profile already exists for this email (active or archived)
  const existingActive = current.active.find(
    (c) =>
      c.platform === 'uptodown' &&
      (c.externalId?.toLowerCase() === cleanEmail || c.handle.toLowerCase().includes(slug)),
  );
  const existingArchived = current.archived.find(
    (c) =>
      c.platform === 'uptodown' &&
      (c.externalId?.toLowerCase() === cleanEmail || c.handle.toLowerCase().includes(slug)),
  );

  if (existingActive || existingArchived) {
    const base = existingActive || existingArchived!;
    const linked: StoredProfileConnection = {
      ...base,
      displayName: safeName,
      enabled: true,
      autoSync: true,
      oauthLinked: true,
      photoURL: safePhoto || base.photoURL,
      connectionStatus: 'Connected',
      updatedAt: nowIso,
      disconnectedAt: undefined,
    };
    current.active = [linked, ...current.active.filter((c) => c.id !== linked.id)];
    current.updatedAt = nowIso;
    writeJsonAtomic(connectionsPath, current);

    return {
      status: 'Connected',
      profile: linked,
      message: `Existing Uptodown developer profile found for ${cleanEmail} and linked automatically.`,
    };
  }

  // Auto-create new developer profile using Google Name, Photo, App Name & App Logo
  const newProfile: StoredProfileConnection = {
    id: `utd_${crypto.createHash('sha256').update(cleanEmail || uid).digest('hex').slice(0, 12)}`,
    platform: 'uptodown',
    displayName: `${safeName} — ${safeAppName}`,
    handle: `https://developer.uptodown.com/${slug}`,
    externalId: cleanEmail || `utd_${slug}`,
    accountType: 'Uptodown Auto-Provisioned Profile',
    enabled: true,
    autoSync: true,
    oauthLinked: true,
    photoURL: safePhoto,
    studioName: safeAppName,
    connectionStatus: 'Created',
    connectedAt: nowIso,
    updatedAt: nowIso,
  };

  current.active = [newProfile, ...current.active.filter((c) => c.id !== newProfile.id)];
  current.updatedAt = nowIso;
  writeJsonAtomic(connectionsPath, current);

  return {
    status: 'Created',
    profile: newProfile,
    message: `No existing Uptodown profile found for ${cleanEmail}. Auto-created "${newProfile.displayName}" using your Google profile & app logo.`,
  };
}

export function listAllUserFoldersForAdmin(): {
  rootFolder: string;
  totalUsers: number;
  totalDurationMinutes: number;
  totalActiveConnections: number;
  totalArchivedConnections: number;
  totalCreations: number;
  users: AdminUserFolderSummary[];
} {
  fs.mkdirSync(USERS_DATA_ROOT, { recursive: true });
  const entries = fs.readdirSync(USERS_DATA_ROOT, { withFileTypes: true }).filter((d) => d.isDirectory());

  const users: AdminUserFolderSummary[] = [];
  let totalDurationMinutes = 0;
  let totalActiveConnections = 0;
  let totalArchivedConnections = 0;
  let totalCreations = 0;

  for (const dirent of entries) {
    const uid = sanitizeUserId(dirent.name);
    if (uid !== dirent.name) continue;
    const { connectionsPath, mediaPath, sessionsPath } = ensureUserFiles(uid);

    const connections = readJsonSafe<UserConnectionsFile>(connectionsPath, {
      userId: uid,
      updatedAt: '',
      active: [],
      archived: [],
    });
    const media = readJsonSafe<UserMediaFile>(mediaPath, {
      userId: uid,
      updatedAt: '',
      items: [],
      counts: { videos: 0, posts: 0, apps: 0, games: 0, websites: 0, other: 0 },
    });
    const sessions = readJsonSafe<UserSessionLogsFile>(sessionsPath, {
      userId: uid,
      firstSeenAt: '',
      lastSeenAt: '',
      totalDurationMinutes: 0,
      sessions: [],
    });

    const userTotalCreations = media.items.length;
    totalDurationMinutes += sessions.totalDurationMinutes || 0;
    totalActiveConnections += connections.active.length;
    totalArchivedConnections += connections.archived.length;
    totalCreations += userTotalCreations;

    users.push({
      userId: uid,
      email: sessions.email || uid,
      displayName: sessions.displayName || uid,
      photoURL: sessions.photoURL,
      firstSeenAt: sessions.firstSeenAt,
      lastSeenAt: sessions.lastSeenAt,
      totalDurationMinutes: sessions.totalDurationMinutes || 0,
      sessionCount: sessions.sessions.length,
      activeConnectionsCount: connections.active.length,
      archivedConnectionsCount: connections.archived.length,
      mediaCounts: media.counts,
      totalCreations: userTotalCreations,
      connections,
      media,
      sessions,
    });
  }

  users.sort((a, b) => Date.parse(b.lastSeenAt || '0') - Date.parse(a.lastSeenAt || '0'));

  return {
    rootFolder: 'backend/users_data',
    totalUsers: users.length,
    totalDurationMinutes,
    totalActiveConnections,
    totalArchivedConnections,
    totalCreations,
    users,
  };
}
