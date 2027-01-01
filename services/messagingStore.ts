import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import nodemailer from 'nodemailer';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DATA_DIR = path.resolve(__dirname, '../data');
const TICKETS_FILE = path.join(DATA_DIR, 'support_tickets.json');
const USER_MESSAGES_FILE = path.join(DATA_DIR, 'user_messages.json');

export interface MediaAttachment {
  id: string;
  name: string;
  mimeType: string;
  kind: 'image' | 'video';
  dataUrl: string;
  sizeBytes: number;
}

export interface SupportTicketRecord {
  id: string;
  userId: string;
  userEmail: string;
  userName: string;
  subject: string;
  message: string;
  attachments: MediaAttachment[];
  status: 'new' | 'reviewed' | 'resolved';
  emailDelivery: 'sent' | 'queued_no_smtp' | 'failed';
  createdAt: string;
  updatedAt: string;
}

export interface AdminUserMessageRecord {
  id: string;
  targetUserId: string;
  targetUserEmail?: string;
  targetUserName?: string;
  title: string;
  body: string;
  attachments: MediaAttachment[];
  sentAt: string;
  readByUserIds: string[];
}

function ensureStoreFile<T>(filePath: string, fallback: T): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, JSON.stringify(fallback, null, 2), 'utf-8');
  }
}

function readJson<T>(filePath: string, fallback: T): T {
  try {
    ensureStoreFile(filePath, fallback);
    const raw = fs.readFileSync(filePath, 'utf-8');
    if (!raw.trim()) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJsonAtomic(filePath: string, payload: unknown): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), 'utf-8');
  fs.renameSync(tmp, filePath);
}

function sanitizeText(val: unknown, maxLen: number): string {
  return String(val || '')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLen);
}

export function sanitizeAttachments(rawList: unknown, options: { allowVideo: boolean; maxCount: number; maxBytesPerItem: number }): MediaAttachment[] {
  if (!Array.isArray(rawList)) return [];
  const results: MediaAttachment[] = [];

  for (const item of rawList.slice(0, options.maxCount)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const dataUrl = typeof obj.dataUrl === 'string' ? obj.dataUrl.trim() : '';
    if (!dataUrl.startsWith('data:')) continue;

    const headerMatch = dataUrl.match(/^data:([^;]+);base64,/i);
    if (!headerMatch) continue;
    const mimeType = headerMatch[1].toLowerCase();
    const isImage = /^image\/(png|jpeg|jpg|webp|gif)$/i.test(mimeType);
    const isVideo = options.allowVideo && /^video\/(mp4|webm|quicktime|ogg)$/i.test(mimeType);
    if (!isImage && !isVideo) continue;

    const base64Part = dataUrl.slice(headerMatch[0].length);
    const approxBytes = Math.floor((base64Part.length * 3) / 4);
    if (approxBytes <= 0 || approxBytes > options.maxBytesPerItem) continue;

    results.push({
      id: `att_${crypto.randomBytes(4).toString('hex')}`,
      name: sanitizeText(obj.name || (isVideo ? 'video.mp4' : 'screenshot.png'), 120),
      mimeType,
      kind: isVideo ? 'video' : 'image',
      dataUrl,
      sizeBytes: approxBytes,
    });
  }

  return results;
}

/**
 * Retrieve hidden Admin email strictly from server environment.
 * NEVER sent to frontend or returned by public endpoints.
 */
export function getServerAdminEmail(): string {
  return (process.env.ADMIN_EMAIL || process.env.ALERT_EMAIL_TO || '').trim();
}

export function isServerAdminEmail(candidateEmail: string | undefined | null): boolean {
  if (!candidateEmail) return false;
  const configured = getServerAdminEmail().toLowerCase();
  if (!configured) return false;
  return candidateEmail.trim().toLowerCase() === configured;
}

async function sendSupportEmailToAdmin(ticket: SupportTicketRecord): Promise<'sent' | 'queued_no_smtp' | 'failed'> {
  const adminTo = getServerAdminEmail();
  const host = (process.env.SMTP_HOST || '').trim();
  const port = Number(process.env.SMTP_PORT) || 587;
  const user = (process.env.SMTP_USER || '').trim();
  const pass = (process.env.SMTP_PASS || '').trim();

  if (!host || !user || !pass || !adminTo) {
    return 'queued_no_smtp';
  }

  try {
    const transporter = nodemailer.createTransport({
      host,
      port,
      secure: port === 465,
      auth: { user, pass },
    });

    const mailAttachments = ticket.attachments.map((att, idx) => {
      const base64Data = att.dataUrl.split(',')[1] || '';
      return {
        filename: att.name || `attachment_${idx + 1}.png`,
        content: Buffer.from(base64Data, 'base64'),
        contentType: att.mimeType,
      };
    });

    await transporter.sendMail({
      from: `"Flame Auto Post Support" <${user}>`,
      to: adminTo,
      replyTo: ticket.userEmail || undefined,
      subject: `[Flame Auto Post Support] ${ticket.subject}`,
      text: [
        `New Help & Support Request`,
        `Ticket ID: ${ticket.id}`,
        `From: ${ticket.userName} (${ticket.userEmail})`,
        `User ID: ${ticket.userId}`,
        `Attachments: ${ticket.attachments.length}`,
        `Submitted: ${ticket.createdAt}`,
        ``,
        `Message:`,
        ticket.message,
      ].join('\n'),
      attachments: mailAttachments,
    });

    return 'sent';
  } catch (err) {
    console.error('[SupportMailer] Email dispatch error:', err instanceof Error ? err.message : String(err));
    return 'failed';
  }
}

export async function createSupportTicket(params: {
  userId: string;
  userEmail: string;
  userName: string;
  subject: string;
  message: string;
  attachments: unknown;
}): Promise<SupportTicketRecord> {
  const nowIso = new Date().toISOString();
  const cleanAttachments = sanitizeAttachments(params.attachments, {
    allowVideo: false,
    maxCount: 4,
    maxBytesPerItem: 3 * 1024 * 1024,
  });

  const ticket: SupportTicketRecord = {
    id: `sup_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    userId: sanitizeText(params.userId, 80) || 'guest',
    userEmail: sanitizeText(params.userEmail, 160) || 'anonymous',
    userName: sanitizeText(params.userName, 120) || 'Creator',
    subject: sanitizeText(params.subject, 160) || 'Help & Support Request',
    message: sanitizeText(params.message, 4000),
    attachments: cleanAttachments,
    status: 'new',
    emailDelivery: 'queued_no_smtp',
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  ticket.emailDelivery = await sendSupportEmailToAdmin(ticket);

  const tickets = readJson<SupportTicketRecord[]>(TICKETS_FILE, []);
  tickets.unshift(ticket);
  writeJsonAtomic(TICKETS_FILE, tickets.slice(0, 200));

  return ticket;
}

export function listSupportTickets(): SupportTicketRecord[] {
  return readJson<SupportTicketRecord[]>(TICKETS_FILE, []);
}

export function updateSupportTicketStatus(
  ticketId: string,
  status: 'new' | 'reviewed' | 'resolved',
): SupportTicketRecord | null {
  const tickets = readJson<SupportTicketRecord[]>(TICKETS_FILE, []);
  const target = tickets.find((t) => t.id === ticketId);
  if (!target) return null;
  target.status = status;
  target.updatedAt = new Date().toISOString();
  writeJsonAtomic(TICKETS_FILE, tickets);
  return target;
}

export function createAdminUserMessage(params: {
  targetUserId: string;
  targetUserEmail?: string;
  targetUserName?: string;
  title: string;
  body: string;
  attachments: unknown;
}): AdminUserMessageRecord {
  const cleanAttachments = sanitizeAttachments(params.attachments, {
    allowVideo: true,
    maxCount: 3,
    maxBytesPerItem: 6 * 1024 * 1024,
  });

  const msg: AdminUserMessageRecord = {
    id: `msg_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    targetUserId: sanitizeText(params.targetUserId, 100) || '*',
    targetUserEmail: params.targetUserEmail ? sanitizeText(params.targetUserEmail, 160) : undefined,
    targetUserName: params.targetUserName ? sanitizeText(params.targetUserName, 120) : undefined,
    title: sanitizeText(params.title, 140) || 'Message from Admin',
    body: sanitizeText(params.body, 3000),
    attachments: cleanAttachments,
    sentAt: new Date().toISOString(),
    readByUserIds: [],
  };

  const list = readJson<AdminUserMessageRecord[]>(USER_MESSAGES_FILE, []);
  list.unshift(msg);
  writeJsonAtomic(USER_MESSAGES_FILE, list.slice(0, 300));
  return msg;
}

export function listMessagesForUser(uid: string): Array<AdminUserMessageRecord & { read: boolean }> {
  const list = readJson<AdminUserMessageRecord[]>(USER_MESSAGES_FILE, []);
  const safeUid = sanitizeText(uid, 100);
  return list
    .filter((m) => m.targetUserId === '*' || m.targetUserId === safeUid)
    .slice(0, 50)
    .map((m) => ({
      ...m,
      read: m.readByUserIds.includes(safeUid),
    }));
}

export function markUserMessageRead(messageId: string, uid: string): boolean {
  const list = readJson<AdminUserMessageRecord[]>(USER_MESSAGES_FILE, []);
  const target = list.find((m) => m.id === messageId);
  if (!target) return false;
  const safeUid = sanitizeText(uid, 100);
  if (!target.readByUserIds.includes(safeUid)) {
    target.readByUserIds.push(safeUid);
    writeJsonAtomic(USER_MESSAGES_FILE, list);
  }
  return true;
}
