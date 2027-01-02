import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type express from 'express';

export type BackgroundJobStatus = 'queued' | 'processing' | 'completed' | 'failed';

export interface BackgroundJobContext {
  jobId: string;
  updateProgress: (progress: number, stage?: string) => void;
  signal: AbortSignal;
}

export interface BackgroundJobRecord<TResult = unknown> {
  id: string;
  type: string;
  ownerUid: string | null;
  status: BackgroundJobStatus;
  progress: number;
  stage: string;
  result?: TResult;
  error?: string;
  tempFilePath?: string;
  downloadFileName?: string;
  downloadContentType?: string;
  createdAt: string;
  updatedAt: string;
  startedAt?: string;
  completedAt?: string;
  createdMs: number;
  finishedMs?: number;
  onCleanup?: () => void | Promise<void>;
}

export interface PublicJobSnapshot<TResult = unknown> {
  ok: true;
  jobId: string;
  type: string;
  status: BackgroundJobStatus;
  progress: number;
  stage: string;
  queuePosition: number;
  result?: TResult;
  error?: string;
  hasDownload?: boolean;
  downloadUrl?: string;
  createdAt: string;
  updatedAt: string;
  startedAt?: string;
  completedAt?: string;
}

export const TEMP_MEDIA_ROOT = path.join(os.tmpdir(), 'fap-media');
const MAX_STORED_JOBS = 200;
const FINISHED_JOB_TTL_MS = 30 * 60 * 1000; // 30 minutes

const jobs = new Map<string, BackgroundJobRecord>();

export async function ensureTempMediaDir(): Promise<string> {
  await fs.promises.mkdir(TEMP_MEDIA_ROOT, { recursive: true });
  return TEMP_MEDIA_ROOT;
}

function sanitizeToken(raw: string): string {
  const cleaned = String(raw || 'tmp').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32);
  return cleaned || 'tmp';
}

export async function createTempMediaPath(prefix: string, ext: string): Promise<string> {
  const dir = await ensureTempMediaDir();
  const safeExt = String(ext || 'bin').replace(/[^a-zA-Z0-9]/g, '').toLowerCase().slice(0, 8) || 'bin';
  const fileName = `${sanitizeToken(prefix)}_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${safeExt}`;
  const fullPath = path.resolve(dir, fileName);
  if (!fullPath.startsWith(dir + path.sep)) {
    throw new Error('Blocked unsafe temporary media path.');
  }
  return fullPath;
}

export async function safeUnlink(filePath?: string | null): Promise<void> {
  if (!filePath) return;
  try {
    await fs.promises.unlink(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT') {
      console.warn(`[TempCleanup] Could not remove ${path.basename(filePath)}:`, (err as Error)?.message || err);
    }
  }
}

export async function safeRm(targetPath?: string | null): Promise<void> {
  if (!targetPath) return;
  try {
    await fs.promises.rm(targetPath, { recursive: true, force: true });
  } catch (err) {
    console.warn(`[TempCleanup] Could not rm ${path.basename(targetPath)}:`, (err as Error)?.message || err);
  }
}

export async function cleanupTempFiles(paths: Array<string | undefined | null>): Promise<void> {
  await Promise.all(paths.map((p) => safeUnlink(p)));
}

/**
 * Sweeps orphaned temporary media files older than `maxAgeMs` from /tmp/fap-media.
 */
export async function cleanupStaleTempFiles(maxAgeMs = 60 * 60 * 1000): Promise<number> {
  let removed = 0;
  try {
    await ensureTempMediaDir();
    const entries = await fs.promises.readdir(TEMP_MEDIA_ROOT, { withFileTypes: true });
    const now = Date.now();
    for (const entry of entries) {
      const fullPath = path.join(TEMP_MEDIA_ROOT, entry.name);
      try {
        const stat = await fs.promises.stat(fullPath);
        if (now - stat.mtimeMs > maxAgeMs) {
          if (entry.isDirectory()) {
            await fs.promises.rm(fullPath, { recursive: true, force: true });
          } else {
            await fs.promises.unlink(fullPath);
          }
          removed += 1;
        }
      } catch {
        // ignore racing file deletions
      }
    }
  } catch {
    // ignore read errors on restricted tmp dirs
  }
  return removed;
}

/**
 * Streams a raw HTTP request body directly to a file on disk without buffering
 * multi-megabyte media payloads inside Node.js RAM.
 * Cleans up partial files automatically on abort, overflow, or stream error.
 */
export async function streamRequestBodyToFile(
  req: express.Request,
  destPath: string,
  maxBytes: number,
): Promise<{ bytesWritten: number }> {
  await fs.promises.mkdir(path.dirname(destPath), { recursive: true });

  return new Promise<{ bytesWritten: number }>((resolve, reject) => {
    let bytesWritten = 0;
    let settled = false;
    const writeStream = fs.createWriteStream(destPath, { flags: 'w' });

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      req.unpipe(writeStream);
      writeStream.destroy();
      void safeUnlink(destPath).finally(() => reject(err));
    };

    const onAborted = () => fail(new Error('Upload stream aborted by client.'));
    const onReqError = (err: Error) => fail(new Error(`Upload read error: ${err.message}`));
    const onData = (chunk: Buffer) => {
      bytesWritten += chunk.length;
      if (bytesWritten > maxBytes) {
        req.pause();
        const mb = Math.round(maxBytes / (1024 * 1024));
        const overflowErr = Object.assign(new Error(`Uploaded file exceeds maximum allowed size (${mb}MB).`), {
          statusCode: 413,
        });
        fail(overflowErr);
      }
    };

    req.once('aborted', onAborted);
    req.once('error', onReqError);
    req.on('data', onData);

    writeStream.once('error', (err) => {
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onReqError);
      req.removeListener('data', onData);
      fail(new Error(`Upload disk write error: ${err.message}`));
    });

    writeStream.once('finish', () => {
      if (settled) return;
      settled = true;
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onReqError);
      req.removeListener('data', onData);
      resolve({ bytesWritten });
    });

    req.pipe(writeStream);
  });
}

/**
 * Decodes a Base64 string in bounded chunks directly into a disk write stream
 * so large images/audio do not duplicate into monolithic in-memory Buffers.
 */
export async function writeBase64StreamToFile(
  rawBase64: string,
  destPath: string,
  maxBytes: number,
): Promise<{ bytesWritten: number }> {
  await fs.promises.mkdir(path.dirname(destPath), { recursive: true });
  const cleaned = String(rawBase64 || '').replace(/^data:[^;]+;base64,/i, '').replace(/\s+/g, '');
  if (!cleaned) {
    throw new Error('Empty media data payload.');
  }

  // Approximate decoded byte length before writing
  const estBytes = Math.floor((cleaned.length * 3) / 4);
  if (estBytes > maxBytes) {
    throw Object.assign(new Error(`Media payload exceeds maximum allowed size (${Math.round(maxBytes / (1024 * 1024))}MB).`), {
      statusCode: 413,
    });
  }

  const CHUNK_CHARS = 65_536; // multiple of 4 for exact base64 chunk boundaries
  return new Promise<{ bytesWritten: number }>((resolve, reject) => {
    const ws = fs.createWriteStream(destPath, { flags: 'w' });
    let settled = false;
    let bytesWritten = 0;
    let offset = 0;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      ws.destroy();
      void safeUnlink(destPath).finally(() => reject(err));
    };

    ws.once('error', (err) => fail(err));
    ws.once('finish', () => {
      if (settled) return;
      settled = true;
      resolve({ bytesWritten });
    });

    const pump = () => {
      try {
        while (offset < cleaned.length && !settled) {
          const slice = cleaned.slice(offset, offset + CHUNK_CHARS);
          offset += slice.length;
          const chunk = Buffer.from(slice, 'base64');
          bytesWritten += chunk.length;
          if (bytesWritten > maxBytes) {
            fail(new Error('Decoded media exceeded maximum allowed size.'));
            return;
          }
          if (!ws.write(chunk)) {
            ws.once('drain', pump);
            return;
          }
        }
        if (!settled) ws.end();
      } catch (err) {
        fail(err instanceof Error ? err : new Error('Base64 stream decode failed.'));
      }
    };

    pump();
  });
}

function pruneJobs(): void {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if (
      (job.status === 'completed' || job.status === 'failed') &&
      job.finishedMs &&
      now - job.finishedMs > FINISHED_JOB_TTL_MS
    ) {
      jobs.delete(id);
      if (job.tempFilePath) void safeUnlink(job.tempFilePath);
      if (job.onCleanup) void Promise.resolve(job.onCleanup()).catch(() => undefined);
    }
  }

  if (jobs.size > MAX_STORED_JOBS) {
    const finished = Array.from(jobs.values())
      .filter((j) => j.status === 'completed' || j.status === 'failed')
      .sort((a, b) => (a.finishedMs || a.createdMs) - (b.finishedMs || b.createdMs));
    while (jobs.size > MAX_STORED_JOBS && finished.length > 0) {
      const oldest = finished.shift()!;
      jobs.delete(oldest.id);
      if (oldest.tempFilePath) void safeUnlink(oldest.tempFilePath);
      if (oldest.onCleanup) void Promise.resolve(oldest.onCleanup()).catch(() => undefined);
    }
  }
}

interface QueueEntry {
  job: BackgroundJobRecord;
  runner: (ctx: BackgroundJobContext) => Promise<unknown>;
  timeoutMs: number;
  cleanup?: () => void | Promise<void>;
}

/**
 * Lightweight bounded-concurrency in-memory task queue so heavy CPU/RAM tasks
 * (FFmpeg rendering, AI image generation, batch processing) execute safely
 * without exhausting RAM or crashing the Node process.
 */
export class AsyncTaskQueue {
  public readonly name: string;
  public readonly concurrency: number;
  private activeCount = 0;
  private pending: QueueEntry[] = [];

  constructor(name: string, concurrency = 1) {
    this.name = name;
    this.concurrency = Math.max(1, Math.floor(concurrency));
  }

  public getStats() {
    return {
      name: this.name,
      concurrency: this.concurrency,
      active: this.activeCount,
      queued: this.pending.length,
    };
  }

  public getQueuePosition(jobId: string): number {
    const idx = this.pending.findIndex((e) => e.job.id === jobId);
    return idx === -1 ? 0 : idx + 1;
  }

  public enqueue<TResult>(options: {
    type: string;
    ownerUid?: string | null;
    initialStage?: string;
    timeoutMs?: number;
    cleanup?: () => void | Promise<void>;
    task: (ctx: BackgroundJobContext) => Promise<{
      result?: TResult;
      tempFilePath?: string;
      downloadFileName?: string;
      downloadContentType?: string;
    } | TResult>;
  }): BackgroundJobRecord<TResult> {
    pruneJobs();

    const now = Date.now();
    const id = `job_${now}_${crypto.randomBytes(5).toString('hex')}`;
    const iso = new Date(now).toISOString();

    const record: BackgroundJobRecord<TResult> = {
      id,
      type: options.type,
      ownerUid: options.ownerUid ?? null,
      status: 'queued',
      progress: 0,
      stage: options.initialStage || 'Queued for background processing...',
      createdAt: iso,
      updatedAt: iso,
      createdMs: now,
      onCleanup: options.cleanup,
    };

    jobs.set(id, record as BackgroundJobRecord);

    this.pending.push({
      job: record as BackgroundJobRecord,
      runner: async (ctx) => options.task(ctx),
      timeoutMs: Math.max(5_000, options.timeoutMs ?? 180_000),
      cleanup: options.cleanup,
    });

    // Defer drain onto the next event-loop tick so HTTP 202 flushes immediately
    setImmediate(() => this.drain());
    return record;
  }

  private drain(): void {
    while (this.activeCount < this.concurrency && this.pending.length > 0) {
      const entry = this.pending.shift()!;
      this.activeCount += 1;
      void this.executeEntry(entry);
    }
  }

  private async executeEntry(entry: QueueEntry): Promise<void> {
    const { job, runner, timeoutMs } = entry;
    const ac = new AbortController();
    let timer: NodeJS.Timeout | undefined;

    const updateProgress = (pct: number, stage?: string) => {
      if (job.status === 'completed' || job.status === 'failed') return;
      const clamped = Math.max(0, Math.min(99, Math.round(Number(pct) || 0)));
      job.progress = Math.max(job.progress, clamped);
      if (stage) job.stage = stage.slice(0, 180);
      job.updatedAt = new Date().toISOString();
    };

    try {
      job.status = 'processing';
      job.startedAt = new Date().toISOString();
      job.updatedAt = job.startedAt;
      job.progress = Math.max(job.progress, 2);
      if (job.stage === 'Queued for background processing...') {
        job.stage = 'Processing task in background...';
      }

      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          ac.abort();
          reject(new Error(`Background task timed out after ${Math.round(timeoutMs / 1000)}s.`));
        }, timeoutMs);
        timer.unref?.();
      });

      const outcome = await Promise.race([
        runner({ jobId: job.id, updateProgress, signal: ac.signal }),
        timeoutPromise,
      ]);

      const obj =
        outcome && typeof outcome === 'object' && ('result' in outcome || 'tempFilePath' in outcome)
          ? (outcome as {
              result?: unknown;
              tempFilePath?: string;
              downloadFileName?: string;
              downloadContentType?: string;
            })
          : { result: outcome };

      job.result = obj.result;
      if (obj.tempFilePath) job.tempFilePath = obj.tempFilePath;
      if (obj.downloadFileName) job.downloadFileName = obj.downloadFileName;
      if (obj.downloadContentType) job.downloadContentType = obj.downloadContentType;
      job.status = 'completed';
      job.progress = 100;
      job.stage = 'Completed';
      job.finishedMs = Date.now();
      job.completedAt = new Date(job.finishedMs).toISOString();
      job.updatedAt = job.completedAt;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err || 'Background task failed.');
      console.error(`[JobQueue:${this.name}] Job ${job.id} (${job.type}) failed:`, msg);
      job.status = 'failed';
      job.error = msg.slice(0, 400);
      job.stage = 'Failed';
      job.finishedMs = Date.now();
      job.completedAt = new Date(job.finishedMs).toISOString();
      job.updatedAt = job.completedAt;
      if (job.tempFilePath) {
        const tmp = job.tempFilePath;
        job.tempFilePath = undefined;
        await safeUnlink(tmp);
      }
      if (entry.cleanup) {
        await Promise.resolve(entry.cleanup()).catch(() => undefined);
      }
    } finally {
      if (timer) clearTimeout(timer);
      this.activeCount = Math.max(0, this.activeCount - 1);
      pruneJobs();
      setImmediate(() => this.drain());
    }
  }
}

export const mediaRenderQueue = new AsyncTaskQueue('media-render', 1);
export const aiMediaQueue = new AsyncTaskQueue('ai-media', 2);

const ALL_QUEUES = [mediaRenderQueue, aiMediaQueue];

export function getJobRecord(jobId: string): BackgroundJobRecord | undefined {
  pruneJobs();
  return jobs.get(String(jobId || '').trim());
}

export function getPublicJobSnapshot(jobId: string): PublicJobSnapshot | null {
  const job = getJobRecord(jobId);
  if (!job) return null;
  let queuePosition = 0;
  if (job.status === 'queued') {
    for (const q of ALL_QUEUES) {
      const pos = q.getQueuePosition(job.id);
      if (pos > 0) {
        queuePosition = pos;
        break;
      }
    }
  }
  const hasDownload = Boolean(job.status === 'completed' && job.tempFilePath);
  return {
    ok: true,
    jobId: job.id,
    type: job.type,
    status: job.status,
    progress: job.progress,
    stage: job.stage,
    queuePosition,
    result: job.status === 'completed' ? job.result : undefined,
    error: job.status === 'failed' ? job.error : undefined,
    hasDownload,
    downloadUrl: hasDownload ? `/api/jobs/${encodeURIComponent(job.id)}/download` : undefined,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    startedAt: job.startedAt,
    completedAt: job.completedAt,
  };
}

export function listJobsForOwner(ownerUid: string, limit = 25): PublicJobSnapshot[] {
  pruneJobs();
  return Array.from(jobs.values())
    .filter((j) => j.ownerUid === ownerUid)
    .sort((a, b) => b.createdMs - a.createdMs)
    .slice(0, Math.max(1, Math.min(50, limit)))
    .map((j) => getPublicJobSnapshot(j.id)!)
    .filter(Boolean);
}

export function getQueueHealthStats() {
  pruneJobs();
  return {
    storedJobs: jobs.size,
    queues: ALL_QUEUES.map((q) => q.getStats()),
    tempDir: TEMP_MEDIA_ROOT,
  };
}

export function consumeJobTempFile(jobId: string): { filePath: string; fileName: string; contentType: string } | null {
  const job = jobs.get(String(jobId || '').trim());
  if (!job || !job.tempFilePath) return null;
  const info = {
    filePath: job.tempFilePath,
    fileName: job.downloadFileName || 'output.bin',
    contentType: job.downloadContentType || 'application/octet-stream',
  };
  job.tempFilePath = undefined;
  return info;
}

// Run periodic temp cleanup so orphaned /tmp/fap-media files never fill disk
let cleanupIntervalStarted = false;
export function startTempCleanupScheduler(): void {
  if (cleanupIntervalStarted) return;
  cleanupIntervalStarted = true;
  void cleanupStaleTempFiles(30 * 60 * 1000).catch(() => undefined);
  const t = setInterval(() => {
    pruneJobs();
    void cleanupStaleTempFiles(60 * 60 * 1000).catch(() => undefined);
  }, 15 * 60 * 1000);
  t.unref?.();
}
