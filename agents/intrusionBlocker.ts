// BACKEND AGENT 2 — Intrusion, Hacker & Attack Blocker (STRICTLY BACKEND-ONLY, ZERO EXTERNAL API)
// Guards against SQL/NoSQL injection, XSS script injection, path traversal, brute-force auth attempts,
// and abnormal request flooding via sliding-window rate limiting and IP quarantine.

import type { NextFunction, Request, Response } from 'express';

export interface AttackEvent {
  id: string;
  ip: string;
  signature: string;
  route: string;
  method: string;
  blocked: boolean;
  timestamp: string;
}

const MAX_ATTACK_LOG = 150;
const RATE_WINDOW_MS = 60_000;
const MAX_REQUESTS_PER_MIN = 360;
const MAX_AUTH_FAILS_PER_10MIN = 20;
const QUARANTINE_MS = 5 * 60_000;

// Content fields allowed to legitimately contain formatted HTML or base64 data URLs
const HTML_CONTENT_FIELDS = new Set([
  'contentHtml',
  'htmlBody',
  'quizHtml',
  'content',
  'markdown',
  'dataUrl',
  'photoUrl',
  'videoUrl',
]);

const SQL_INJECTION_RE =
  /(\bunion\s+all\s+select\b|\bunion\s+select\b|;\s*drop\s+table\b|;\s*delete\s+from\b|'\s*or\s+'1'='1|"\s*or\s+"1"="1)/i;
const XSS_DANGEROUS_RE =
  /(<\s*script\b[^>]*>|javascript\s*:|onerror\s*=|onload\s*=|<\s*iframe\b[^>]*src\s*=\s*["']?javascript:)/i;
const PATH_TRAVERSAL_RE = /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\\)/i;
const NOSQL_KEY_RE = /^(\$|\b__proto__\b|\bconstructor\b|\bprototype\b)/;

class IntrusionBlockerAgent {
  private readonly trafficBuckets = new Map<string, number[]>();
  private readonly authFailures = new Map<string, number[]>();
  private readonly quarantinedIps = new Map<string, number>();
  private readonly attackLog: AttackEvent[] = [];
  private blockedCount = 0;
  private alertCallback: ((event: AttackEvent) => void) | null = null;

  onCriticalBreach(cb: (event: AttackEvent) => void): void {
    this.alertCallback = cb;
  }

  getClientIp(req: Request): string {
    const fwd = req.headers['x-forwarded-for'];
    let raw = '';
    if (typeof fwd === 'string' && fwd.trim()) {
      raw = fwd.split(',')[0].trim();
    } else if (Array.isArray(fwd) && fwd[0]) {
      raw = String(fwd[0]).split(',')[0].trim();
    } else {
      raw = req.ip || req.socket?.remoteAddress || 'unknown';
    }
    return raw.replace(/^::ffff:/i, '').trim() || 'unknown';
  }

  recordAttack(ip: string, signature: string, req: Request, blocked = true): AttackEvent {
    if (blocked) this.blockedCount++;
    const evt: AttackEvent = {
      id: `atk_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      ip: ip.slice(0, 64),
      signature,
      route: (req.originalUrl || req.path || '/').slice(0, 140),
      method: (req.method || 'GET').slice(0, 12),
      blocked,
      timestamp: new Date().toISOString(),
    };
    this.attackLog.unshift(evt);
    if (this.attackLog.length > MAX_ATTACK_LOG) {
      this.attackLog.length = MAX_ATTACK_LOG;
    }
    if (this.alertCallback && blocked && signature !== 'RATE_LIMIT_BURST') {
      this.alertCallback(evt);
    }
    return evt;
  }

  recordAuthFailure(req: Request): boolean {
    const ip = this.getClientIp(req);
    const now = Date.now();
    const list = (this.authFailures.get(ip) || []).filter((t) => now - t < QUARANTINE_MS);
    list.push(now);
    this.authFailures.set(ip, list);
    if (list.length >= MAX_AUTH_FAILS_PER_10MIN) {
      this.quarantinedIps.set(ip, now + QUARANTINE_MS);
      this.recordAttack(ip, 'BRUTE_FORCE_AUTH_LOCKOUT', req, true);
      return true;
    }
    return false;
  }

  private inspectValue(value: unknown, keyName = '', depth = 0): string | null {
    if (depth > 6 || value === null || value === undefined) return null;
    if (typeof value === 'string') {
      if (keyName === 'dataUrl' && /^data:(image|video)\//i.test(value)) {
        return null;
      }
      const sample = value.slice(0, 4000);
      if (!HTML_CONTENT_FIELDS.has(keyName) && XSS_DANGEROUS_RE.test(sample)) {
        return 'XSS_PAYLOAD_DETECTED';
      }
      if (SQL_INJECTION_RE.test(sample)) {
        return 'SQL_INJECTION_PATTERN';
      }
      if (keyName !== 'url' && keyName !== 'feedUrl' && keyName !== 'dataUrl' && PATH_TRAVERSAL_RE.test(sample)) {
        return 'PATH_TRAVERSAL_ATTEMPT';
      }
      return null;
    }
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 40)) {
        const hit = this.inspectValue(item, keyName, depth + 1);
        if (hit) return hit;
      }
      return null;
    }
    if (typeof value === 'object') {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        if (NOSQL_KEY_RE.test(k)) {
          return 'NOSQL_OPERATOR_OR_PROTO_POLLUTION';
        }
        const hit = this.inspectValue(v, k, depth + 1);
        if (hit) return hit;
      }
    }
    return null;
  }

  middleware() {
    return (req: Request, res: Response, next: NextFunction) => {
      // Allow health check & static assets without overhead
      const p = req.path || '/';
      if (p === '/api/health' || p.startsWith('/.well-known/') || (!p.startsWith('/api/') && req.method === 'GET')) {
        if (PATH_TRAVERSAL_RE.test(decodeURIComponentSafe(req.originalUrl || ''))) {
          const ip = this.getClientIp(req);
          this.recordAttack(ip, 'PATH_TRAVERSAL_URL', req, true);
          res.status(400).json({ error: 'Invalid request path.' });
          return;
        }
        next();
        return;
      }

      const ip = this.getClientIp(req);
      const isLoopback = ip === '127.0.0.1' || ip === '::1' || ip === 'localhost';
      const now = Date.now();

      // 1. Check active IP quarantine (never lock out local dev loopback)
      if (!isLoopback) {
        const quarantineUntil = this.quarantinedIps.get(ip);
        if (quarantineUntil && quarantineUntil > now) {
          res.status(429).json({
            error: 'Too many suspicious requests. Temporary protection lock active; try again shortly.',
          });
          return;
        } else if (quarantineUntil) {
          this.quarantinedIps.delete(ip);
        }
      }

      // 2. Sliding-window rate limiting per IP
      const hits = (this.trafficBuckets.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
      hits.push(now);
      this.trafficBuckets.set(ip, hits);
      if (!isLoopback && hits.length > MAX_REQUESTS_PER_MIN) {
        this.recordAttack(ip, 'RATE_LIMIT_BURST', req, true);
        res.status(429).json({ error: 'Rate limit exceeded. Slow down and retry in a moment.' });
        return;
      }

      // 3. URL path traversal check
      if (PATH_TRAVERSAL_RE.test(decodeURIComponentSafe(req.originalUrl || ''))) {
        this.recordAttack(ip, 'PATH_TRAVERSAL_URL', req, true);
        res.status(400).json({ error: 'Blocked invalid path sequence.' });
        return;
      }

      // 4. Query parameter inspection
      const queryHit = this.inspectValue(req.query);
      if (queryHit) {
        this.recordAttack(ip, queryHit, req, true);
        res.status(400).json({ error: 'Request query contained disallowed characters or pattern.' });
        return;
      }

      // 5. Request body inspection (skips legitimate HTML publishing content fields for XSS regex)
      if (req.body && typeof req.body === 'object') {
        const bodyHit = this.inspectValue(req.body);
        if (bodyHit) {
          this.recordAttack(ip, bodyHit, req, true);
          res.status(400).json({ error: 'Request payload rejected by server security filter.' });
          return;
        }
      }

      // Periodically prune stale IP maps to keep memory tiny
      if (this.trafficBuckets.size > 500) {
        for (const [key, arr] of this.trafficBuckets.entries()) {
          if (arr.every((t) => now - t >= RATE_WINDOW_MS)) {
            this.trafficBuckets.delete(key);
          }
        }
      }

      next();
    };
  }

  getInternalSnapshot() {
    return {
      blockedCount: this.blockedCount,
      quarantinedCount: this.quarantinedIps.size,
      recentAttacks: this.attackLog.slice(0, 15),
    };
  }
}

function decodeURIComponentSafe(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

export const intrusionBlocker = new IntrusionBlockerAgent();
