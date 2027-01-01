import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { readJsonSafe, writeJsonAtomicSync } from './utils/safeJsonStore';

const ADMIN_SESSION_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours
const adminTokenSecret = process.env.ADMIN_TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_AUTH_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'data', 'admin_auth.json');

interface PasswordHashState {
  salt: string;
  hash: string;
  ownerEmail?: string;
  updatedAt: string;
}

interface AdminSession {
  tokenId: string;
  email: string;
  createdAt: number;
  expiresAt: number;
}

export interface MultiApiRequest {
  id: string;
  userId: string;
  userEmail: string;
  reason: string;
  requestedSlots: number;
  status: 'pending' | 'approved' | 'rejected';
  adminNote?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AdminUserTask {
  id: string;
  targetUserId: string;
  targetUserEmail: string;
  title: string;
  prompt: string;
  options: string[];
  status: 'open' | 'submitted' | 'dismissed';
  selectedOption?: string;
  userFeedback?: string;
  diagnosticResult?: string;
  createdAt: string;
  respondedAt?: string;
}

function loadPersistedAdminAuth(): PasswordHashState | null {
  const raw = readJsonSafe<Partial<PasswordHashState> | null>(ADMIN_AUTH_FILE, null);
  if (raw && typeof raw.salt === 'string' && typeof raw.hash === 'string' && raw.salt && raw.hash) {
    return {
      salt: raw.salt,
      hash: raw.hash,
      ownerEmail: typeof raw.ownerEmail === 'string' ? raw.ownerEmail.trim().toLowerCase() : undefined,
      updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
    };
  }
  return null;
}

function savePersistedAdminAuth(state: PasswordHashState): void {
  try {
    writeJsonAtomicSync(ADMIN_AUTH_FILE, state, { mode: 0o600 });
  } catch {
    // Non-fatal in read-only sandboxes; remains active in memory
  }
}

let claimedPasswordHash: PasswordHashState | null = loadPersistedAdminAuth();
const adminSessions = new Map<string, AdminSession>();
const multiApiRequests: MultiApiRequest[] = [];
const approvedSlotCounts = new Map<string, number>(); // userId -> unlocked slots (default 1, max 5)
const adminTasks: AdminUserTask[] = [];

function hashPassword(password: string, existingSalt?: string): { salt: string; hash: string } {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function getEnvAdminPassword(): string {
  return (process.env.ADMIN_PANEL_PASSWORD || '').trim();
}

export function getClaimedAdminOwnerEmail(): string {
  return (claimedPasswordHash?.ownerEmail || '').trim().toLowerCase();
}

export function isAdminPasswordConfigured(): { configured: boolean; envManaged: boolean; ownerClaimed: boolean } {
  const envPass = getEnvAdminPassword();
  return {
    configured: Boolean(envPass) || Boolean(claimedPasswordHash),
    envManaged: Boolean(envPass),
    ownerClaimed: Boolean(claimedPasswordHash?.ownerEmail),
  };
}

export function claimFirstRunAdminPassword(
  newPassword: string,
  ownerEmail?: string,
): { ok: boolean; error?: string } {
  if (getEnvAdminPassword()) {
    return { ok: false, error: 'ADMIN_PANEL_PASSWORD is already managed via server Secrets.' };
  }
  if (claimedPasswordHash) {
    return { ok: false, error: 'Admin password is already claimed. Sign in or change it inside /admin.' };
  }
  const trimmed = newPassword.trim();
  if (trimmed.length < 8) {
    return { ok: false, error: 'Choose a strong password (at least 8 characters).' };
  }
  const { salt, hash } = hashPassword(trimmed);
  const nextState: PasswordHashState = {
    salt,
    hash,
    ownerEmail: ownerEmail ? ownerEmail.trim().toLowerCase() : undefined,
    updatedAt: new Date().toISOString(),
  };
  claimedPasswordHash = nextState;
  savePersistedAdminAuth(nextState);
  return { ok: true };
}

export function verifyAdminPassword(candidate: string): boolean {
  const trimmed = candidate.trim();
  if (!trimmed) return false;
  const envPass = getEnvAdminPassword();
  if (envPass) {
    const a = Buffer.from(trimmed, 'utf8');
    const b = Buffer.from(envPass, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  if (!claimedPasswordHash) return false;
  const { hash } = hashPassword(trimmed, claimedPasswordHash.salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(claimedPasswordHash.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function changeAdminPassword(currentPassword: string, nextPassword: string): { ok: boolean; error?: string } {
  if (getEnvAdminPassword()) {
    return {
      ok: false,
      error: 'ADMIN_PANEL_PASSWORD is set via environment Secrets. Update it in Settings → Secrets to change it.',
    };
  }
  if (!verifyAdminPassword(currentPassword)) {
    return { ok: false, error: 'Current admin password is incorrect.' };
  }
  const trimmedNext = nextPassword.trim();
  if (trimmedNext.length < 8) {
    return { ok: false, error: 'New password must be at least 8 characters long.' };
  }
  const { salt, hash } = hashPassword(trimmedNext);
  const nextState: PasswordHashState = {
    salt,
    hash,
    ownerEmail: claimedPasswordHash?.ownerEmail,
    updatedAt: new Date().toISOString(),
  };
  claimedPasswordHash = nextState;
  savePersistedAdminAuth(nextState);
  adminSessions.clear();
  return { ok: true };
}

export function createAdminSession(email: string): { token: string; expiresAt: string } {
  const tokenId = crypto.randomBytes(16).toString('hex');
  const createdAt = Date.now();
  const expiresAt = createdAt + ADMIN_SESSION_TTL_MS;
  const payload = `${tokenId}.${expiresAt}`;
  const sig = crypto.createHmac('sha256', adminTokenSecret).update(payload).digest('base64url');
  adminSessions.set(tokenId, { tokenId, email, createdAt, expiresAt });
  return { token: `${payload}.${sig}`, expiresAt: new Date(expiresAt).toISOString() };
}

export function verifyAdminSessionToken(rawToken: string): AdminSession | null {
  const parts = rawToken.trim().split('.');
  if (parts.length !== 3) return null;
  const [tokenId, expStr, providedSig] = parts;
  const expiresAt = Number(expStr);
  if (!tokenId || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) return null;
  const expectedSig = crypto
    .createHmac('sha256', adminTokenSecret)
    .update(`${tokenId}.${expiresAt}`)
    .digest('base64url');
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return adminSessions.get(tokenId) || null;
}

export function revokeAdminSession(rawToken: string): void {
  const session = verifyAdminSessionToken(rawToken);
  if (session) adminSessions.delete(session.tokenId);
}

// --- Multi-API Approval Queue (1 slot default, up to 5 slots when approved) ---
export function getUserApprovedSlotLimit(userId: string): { slotsAllowed: number; status: 'standard' | 'pending' | 'approved' | 'rejected' } {
  const approved = approvedSlotCounts.get(userId);
  if (approved && approved > 1) return { slotsAllowed: approved, status: 'approved' };
  const latest = multiApiRequests.find((r) => r.userId === userId);
  if (!latest) return { slotsAllowed: 1, status: 'standard' };
  if (latest.status === 'pending') return { slotsAllowed: 1, status: 'pending' };
  if (latest.status === 'rejected') return { slotsAllowed: 1, status: 'rejected' };
  return { slotsAllowed: approved || 5, status: 'approved' };
}

export function submitMultiApiRequest(params: {
  userId: string;
  userEmail: string;
  reason: string;
  requestedSlots: number;
}): MultiApiRequest {
  const existingPending = multiApiRequests.find((r) => r.userId === params.userId && r.status === 'pending');
  if (existingPending) {
    existingPending.reason = params.reason.slice(0, 600);
    existingPending.requestedSlots = Math.max(2, Math.min(5, params.requestedSlots || 5));
    existingPending.updatedAt = new Date().toISOString();
    return existingPending;
  }
  const now = new Date().toISOString();
  const req: MultiApiRequest = {
    id: `req_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    userId: params.userId.slice(0, 80),
    userEmail: params.userEmail.slice(0, 140),
    reason: params.reason.slice(0, 600),
    requestedSlots: Math.max(2, Math.min(5, params.requestedSlots || 5)),
    status: 'pending',
    createdAt: now,
    updatedAt: now,
  };
  multiApiRequests.unshift(req);
  return req;
}

export function listMultiApiRequests(): MultiApiRequest[] {
  return [...multiApiRequests];
}

export function decideMultiApiRequest(id: string, decision: 'approved' | 'rejected', adminNote?: string): MultiApiRequest | null {
  const found = multiApiRequests.find((r) => r.id === id);
  if (!found) return null;
  found.status = decision;
  found.adminNote = adminNote ? adminNote.slice(0, 300) : undefined;
  found.updatedAt = new Date().toISOString();
  if (decision === 'approved') {
    approvedSlotCounts.set(found.userId, Math.max(4, Math.min(5, found.requestedSlots)));
  } else {
    approvedSlotCounts.delete(found.userId);
  }
  return found;
}

// --- Admin-to-User Review & Task Dispatch System ---
export function dispatchAdminTask(params: {
  targetUserId: string;
  targetUserEmail: string;
  title: string;
  prompt: string;
  options: string[];
}): AdminUserTask {
  const task: AdminUserTask = {
    id: `task_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    targetUserId: params.targetUserId.trim().slice(0, 80),
    targetUserEmail: params.targetUserEmail.trim().slice(0, 140),
    title: params.title.trim().slice(0, 120),
    prompt: params.prompt.trim().slice(0, 600),
    options: (params.options || [])
      .map((o) => o.trim().slice(0, 80))
      .filter(Boolean)
      .slice(0, 6),
    status: 'open',
    createdAt: new Date().toISOString(),
  };
  adminTasks.unshift(task);
  return task;
}

export function listAllAdminTasks(): AdminUserTask[] {
  return [...adminTasks];
}

export function listTasksForUser(userId: string, userEmail: string): AdminUserTask[] {
  const lowerEmail = userEmail.toLowerCase();
  return adminTasks.filter(
    (t) =>
      t.targetUserId === userId ||
      t.targetUserId === '*' ||
      (t.targetUserEmail && t.targetUserEmail.toLowerCase() === lowerEmail),
  );
}

export function respondToTask(params: {
  taskId: string;
  userId: string;
  userEmail: string;
  action: 'submit' | 'dismiss';
  selectedOption?: string;
  userFeedback?: string;
}): AdminUserTask | null {
  const task = adminTasks.find((t) => t.id === params.taskId);
  if (!task) return null;
  const allowed =
    task.targetUserId === params.userId ||
    task.targetUserId === '*' ||
    (task.targetUserEmail && task.targetUserEmail.toLowerCase() === params.userEmail.toLowerCase());
  if (!allowed) return null;

  task.status = params.action === 'dismiss' ? 'dismissed' : 'submitted';
  task.selectedOption = params.selectedOption?.slice(0, 100);
  task.userFeedback = params.userFeedback?.slice(0, 1200);
  task.respondedAt = new Date().toISOString();
  task.diagnosticResult =
    params.action === 'submit'
      ? 'Logged in Admin Diagnostics & queued for local heuristic check.'
      : 'Dismissed by user.';
  return task;
}
