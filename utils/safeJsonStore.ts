import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const UTILS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const BACKEND_ROOT = path.resolve(UTILS_DIR, '..');
export const PUBLIC_UPLOADS_ROOT = path.resolve(BACKEND_ROOT, 'public', 'uploads');
export const CMS_UPLOADS_DIR = path.resolve(PUBLIC_UPLOADS_ROOT, 'cms');
export const MEDIA_UPLOADS_DIR = path.resolve(PUBLIC_UPLOADS_ROOT, 'media');

const perFileLocks = new Map<string, Promise<void>>();
let tmpSeq = 0;

function ensureDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true });
}

function sanitizePrefix(raw: string): string {
  const cleaned = String(raw || 'asset')
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .replace(/_+/g, '_')
    .slice(0, 40);
  return cleaned || 'asset';
}

function stripBomAndNulls(raw: string): string {
  return raw.replace(/^\uFEFF/, '').replace(/\u0000/g, '');
}

function backupCorruptFile(filePath: string): void {
  try {
    if (!fs.existsSync(filePath)) return;
    const bakPath = `${filePath}.bak`;
    fs.copyFileSync(filePath, bakPath);
  } catch {
    // Non-fatal; never crash startup during recovery
  }
}

export interface WriteJsonOptions {
  mode?: number;
}

/**
 * Safely reads and parses a JSON file.
 * - Strips UTF-8 BOM and stray null bytes.
 * - Automatically creates `<filePath>.bak` and returns `fallback` if JSON is corrupted.
 */
export function readJsonSafe<T>(filePath: string, fallback: T): T {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const rawBuf = fs.readFileSync(filePath);
    if (rawBuf.length === 0) return fallback;
    const text = stripBomAndNulls(rawBuf.toString('utf8')).trim();
    if (!text) return fallback;
    return JSON.parse(text) as T;
  } catch {
    backupCorruptFile(filePath);
    return fallback;
  }
}

/**
 * Synchronous atomic JSON write (temp file -> rename) with pretty UTF-8 formatting.
 */
export function writeJsonAtomicSync(
  filePath: string,
  data: unknown,
  options: WriteJsonOptions = {},
): void {
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const seq = ++tmpSeq;
  const tmpPath = `${filePath}.${process.pid}.${seq}.tmp`;
  const serialized = `${JSON.stringify(data, null, 2)}\n`;
  try {
    if (typeof options.mode === 'number') {
      fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: options.mode });
    } else {
      fs.writeFileSync(tmpPath, serialized, 'utf8');
    }
    fs.renameSync(tmpPath, filePath);
    if (typeof options.mode === 'number') {
      try {
        fs.chmodSync(filePath, options.mode);
      } catch {
        // ignore chmod errors on restricted filesystems
      }
    }
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/**
 * Serialized async atomic JSON write using a per-file promise queue so concurrent
 * requests never interleave or truncate a JSON file mid-write.
 */
export function writeJsonAtomic(
  filePath: string,
  data: unknown,
  options: WriteJsonOptions = {},
): Promise<void> {
  const normalizedPath = path.resolve(filePath);
  const prev = perFileLocks.get(normalizedPath) || Promise.resolve();
  const next = prev
    .catch(() => undefined)
    .then(async () => {
      const dir = path.dirname(normalizedPath);
      await fs.promises.mkdir(dir, { recursive: true });
      const seq = ++tmpSeq;
      const tmpPath = `${normalizedPath}.${process.pid}.${seq}.tmp`;
      const serialized = `${JSON.stringify(data, null, 2)}\n`;
      try {
        if (typeof options.mode === 'number') {
          await fs.promises.writeFile(tmpPath, serialized, { encoding: 'utf8', mode: options.mode });
        } else {
          await fs.promises.writeFile(tmpPath, serialized, 'utf8');
        }
        await fs.promises.rename(tmpPath, normalizedPath);
      } catch (err) {
        await fs.promises.unlink(tmpPath).catch(() => undefined);
        throw err;
      }
    });
  perFileLocks.set(normalizedPath, next);
  return next.finally(() => {
    if (perFileLocks.get(normalizedPath) === next) {
      perFileLocks.delete(normalizedPath);
    }
  });
}

const MIME_TO_EXT: Record<string, string> = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/jpg': 'jpg',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'audio/wav': 'wav',
  'audio/x-wav': 'wav',
  'audio/mpeg': 'mp3',
  'audio/mp3': 'mp3',
  'audio/ogg': 'ogg',
  'audio/webm': 'webm',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
};

/**
 * Extracts a `data:<mime>;base64,...` string to `backend/public/uploads/<category>/`
 * and returns a lightweight `/uploads/<category>/<filename>` URL.
 */
export function saveDataUrlToUploads(
  rawDataUrl: string,
  category: 'cms' | 'media',
  prefix: string,
): string | null {
  const trimmed = String(rawDataUrl || '').trim();
  const match = trimmed.match(/^data:([a-zA-Z0-9.+/-]+);base64,([A-Za-z0-9+/=\s]+)$/);
  if (!match) return null;
  const mime = match[1].toLowerCase();
  const ext = MIME_TO_EXT[mime];
  if (!ext) return null;
  const buf = Buffer.from(match[2].replace(/\s+/g, ''), 'base64');
  const maxBytes = mime.startsWith('video/') ? 25 * 1024 * 1024 : 10 * 1024 * 1024;
  if (!buf.length || buf.length > maxBytes) return null;

  const targetDir = category === 'cms' ? CMS_UPLOADS_DIR : MEDIA_UPLOADS_DIR;
  ensureDir(targetDir);
  const fileName = `${sanitizePrefix(prefix)}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.${ext}`;
  const fullPath = path.resolve(targetDir, fileName);
  if (!fullPath.startsWith(targetDir + path.sep)) return null;
  fs.writeFileSync(fullPath, buf);
  return `/uploads/${category}/${fileName}`;
}

/**
 * Non-blocking chunked-stream variant of saveDataUrlToUploads so large image/audio/video
 * data URLs are decoded incrementally to disk without duplicating giant Buffers in RAM.
 */
export async function saveDataUrlToUploadsAsync(
  rawDataUrl: string,
  category: 'cms' | 'media',
  prefix: string,
): Promise<string | null> {
  const trimmed = String(rawDataUrl || '').trim();
  const match = trimmed.match(/^data:([a-zA-Z0-9.+/-]+);base64,([A-Za-z0-9+/=\s]+)$/);
  if (!match) return null;
  const mime = match[1].toLowerCase();
  const ext = MIME_TO_EXT[mime];
  if (!ext) return null;

  const cleaned = match[2].replace(/\s+/g, '');
  const maxBytes = mime.startsWith('video/') ? 25 * 1024 * 1024 : 10 * 1024 * 1024;
  const estBytes = Math.floor((cleaned.length * 3) / 4);
  if (!estBytes || estBytes > maxBytes) return null;

  const targetDir = category === 'cms' ? CMS_UPLOADS_DIR : MEDIA_UPLOADS_DIR;
  await fs.promises.mkdir(targetDir, { recursive: true });
  const fileName = `${sanitizePrefix(prefix)}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.${ext}`;
  const fullPath = path.resolve(targetDir, fileName);
  if (!fullPath.startsWith(targetDir + path.sep)) return null;

  const CHUNK_CHARS = 65_536;
  await new Promise<void>((resolve, reject) => {
    const ws = fs.createWriteStream(fullPath, { flags: 'w' });
    let offset = 0;
    let total = 0;
    let done = false;
    const fail = (err: Error) => {
      if (done) return;
      done = true;
      ws.destroy();
      void fs.promises.unlink(fullPath).catch(() => undefined).finally(() => reject(err));
    };
    ws.once('error', fail);
    ws.once('finish', () => {
      if (done) return;
      done = true;
      resolve();
    });
    const pump = () => {
      try {
        while (offset < cleaned.length && !done) {
          const slice = cleaned.slice(offset, offset + CHUNK_CHARS);
          offset += slice.length;
          const chunk = Buffer.from(slice, 'base64');
          total += chunk.length;
          if (total > maxBytes) {
            fail(new Error('Payload exceeds max upload size.'));
            return;
          }
          if (!ws.write(chunk)) {
            ws.once('drain', pump);
            return;
          }
        }
        if (!done) ws.end();
      } catch (err) {
        fail(err instanceof Error ? err : new Error('Decode failed'));
      }
    };
    pump();
  });

  return `/uploads/${category}/${fileName}`;
}

/**
 * Saves a raw Base64 audio payload (WAV/MP3/OGG) without a `data:` prefix
 * into `backend/public/uploads/media/` and returns `/uploads/media/<filename>`.
 */
export function saveRawAudioBase64ToUploads(rawBase64: string, prefix: string): string | null {
  const cleaned = String(rawBase64 || '').replace(/\s+/g, '');
  if (cleaned.length < 128) return null;
  if (cleaned.startsWith('data:')) {
    return saveDataUrlToUploads(cleaned, 'media', prefix);
  }
  const buf = Buffer.from(cleaned, 'base64');
  if (!buf.length || buf.length > 10 * 1024 * 1024) return null;

  let ext = 'wav';
  if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === 'RIFF') ext = 'wav';
  else if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === 'OggS') ext = 'ogg';
  else if (buf.length >= 3 && buf.subarray(0, 3).toString('ascii') === 'ID3') ext = 'mp3';
  else if (buf.length >= 2 && buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0) ext = 'mp3';

  ensureDir(MEDIA_UPLOADS_DIR);
  const fileName = `${sanitizePrefix(prefix)}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.${ext}`;
  const fullPath = path.resolve(MEDIA_UPLOADS_DIR, fileName);
  if (!fullPath.startsWith(MEDIA_UPLOADS_DIR + path.sep)) return null;
  fs.writeFileSync(fullPath, buf);
  return `/uploads/media/${fileName}`;
}

/**
 * Recursively replaces any large inline `data:(image|audio|video)/...;base64,...`
 * strings with lightweight `/uploads/<category>/<filename>` URLs so JSON stores stay small.
 */
export function externalizeDataUrlsInObject<T>(
  value: T,
  category: 'cms' | 'media',
  prefix = 'asset',
): T {
  if (typeof value === 'string') {
    if (value.length > 2048 && /^data:(image|audio|video)\//i.test(value)) {
      const saved = saveDataUrlToUploads(value, category, prefix);
      if (saved) return saved as unknown as T;
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => externalizeDataUrlsInObject(item, category, `${prefix}_${idx}`)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = externalizeDataUrlsInObject(v, category, k);
    }
    return out as T;
  }
  return value;
}
