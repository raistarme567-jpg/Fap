// BACKEND AGENT 3 — Root Health Auditor & Auto-Email Alert Dispatcher (STRICTLY BACKEND-ONLY)
// Periodically audits backend health and automatically emails diagnostic alerts via SMTP (nodemailer)
// configured strictly through backend process.env (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, ALERT_EMAIL_TO).
// Never logs or exposes SMTP credentials to the frontend.

import nodemailer from 'nodemailer';
import { httpSelfHealer } from './httpSelfHealer';
import { intrusionBlocker } from './intrusionBlocker';

export interface DiagnosticAlertPayload {
  severity: 'critical' | 'security' | 'warning';
  errorCode: string;
  route: string;
  summary: string;
  trace?: string;
  classification: 'attack_blocked' | 'service_stalled' | 'runtime_error';
  recommendation: string;
}

const DEDUPE_WINDOW_MS = 10 * 60_000; // avoid email storms for repeated identical issues

class RootHealthAuditorAgent {
  private timer: NodeJS.Timeout | null = null;
  private readonly sentDedupe = new Map<string, number>();
  private emailsSent = 0;

  private getSmtpConfig() {
    const host = (process.env.SMTP_HOST || '').trim();
    const port = Number(process.env.SMTP_PORT) || 587;
    const user = (process.env.SMTP_USER || '').trim();
    const pass = (process.env.SMTP_PASS || '').trim();
    const to = (process.env.ALERT_EMAIL_TO || '').trim();
    const configured = Boolean(host && user && pass && to && !to.includes('[ENTER_YOUR_EMAIL_HERE]'));
    return { host, port, user, pass, to, configured };
  }

  private getRecommendation(code: string, classification: DiagnosticAlertPayload['classification']): string {
    if (classification === 'attack_blocked') {
      return '1. No action needed immediately — the attack was blocked automatically.\n2. Review repeated source IPs if frequency climbs.\n3. Consider rotating sensitive passcodes if brute-force attempts persist.';
    }
    if (code === '502') {
      return '1. Check upstream API availability (Gemini, WordPress, or RSS host).\n2. Verify outbound network connectivity and timeout limits.\n3. Restart server if upstream pool remains stalled.';
    }
    if (code === '500') {
      return '1. Inspect the route trace above for null/undefined inputs or schema mismatches.\n2. Confirm required environment secrets (GEMINI_API_KEY, etc.) are configured.\n3. Review recent backend changes and re-test the route.';
    }
    return '1. Monitor server RSS memory and active background tasks.\n2. Verify backend environment variables are present.\n3. Restart the service if warnings continue.';
  }

  async dispatchAlert(payload: DiagnosticAlertPayload): Promise<boolean> {
    const dedupeKey = `${payload.classification}:${payload.errorCode}:${payload.route}`;
    const now = Date.now();
    const lastSent = this.sentDedupe.get(dedupeKey);
    if (lastSent && now - lastSent < DEDUPE_WINDOW_MS) {
      return false;
    }
    this.sentDedupe.set(dedupeKey, now);

    const timestamp = new Date().toISOString();
    const smtp = this.getSmtpConfig();

    const subject = `[Flame Auto Post Root Alert] [${payload.severity.toUpperCase()}] ${payload.errorCode} on ${payload.route}`;
    const textBody = [
      `Flame Auto Post — Backend Root Health Auditor`,
      `=============================================`,
      `Timestamp:      ${timestamp}`,
      `Severity:       ${payload.severity.toUpperCase()}`,
      `Error Code:     ${payload.errorCode}`,
      `Route / Module: ${payload.route}`,
      `Classification: ${payload.classification === 'attack_blocked' ? 'Attack Blocked Automatically' : payload.classification === 'service_stalled' ? 'Service Stalled / High Load' : 'Unresolved Runtime Error'}`,
      ``,
      `Summary:`,
      payload.summary,
      ``,
      payload.trace ? `Root Cause Trace:\n${payload.trace.slice(0, 1000)}\n` : '',
      `Step-by-Step Fix Recommendation:`,
      payload.recommendation || this.getRecommendation(payload.errorCode, payload.classification),
    ]
      .filter(Boolean)
      .join('\n');

    if (!smtp.configured) {
      // SMTP is strictly optional — skip silently when not configured
      return false;
    }

    try {
      const transporter = nodemailer.createTransport({
        host: smtp.host,
        port: smtp.port,
        secure: smtp.port === 465,
        auth: { user: smtp.user, pass: smtp.pass },
      });
      await transporter.sendMail({
        from: `"Flame Auto Post Auditor" <${smtp.user}>`,
        to: smtp.to,
        subject,
        text: textBody,
      });
      this.emailsSent++;
      return true;
    } catch (err) {
      console.error('[RootAuditor] SMTP dispatch failed:', err instanceof Error ? err.message : String(err));
      return false;
    }
  }

  start(): void {
    // Wire critical unresolved alerts from Agent 1 & Agent 2
    httpSelfHealer.onUnresolvedCritical((evt) => {
      void this.dispatchAlert({
        severity: 'critical',
        errorCode: String(evt.code),
        route: evt.route,
        summary: `Unresolved ${evt.code} after self-healing action: ${evt.action}`,
        trace: evt.trace,
        classification: evt.code === 502 ? 'service_stalled' : 'runtime_error',
        recommendation: this.getRecommendation(String(evt.code), evt.code === 502 ? 'service_stalled' : 'runtime_error'),
      });
    });

    intrusionBlocker.onCriticalBreach((evt) => {
      void this.dispatchAlert({
        severity: 'security',
        errorCode: evt.signature,
        route: evt.route,
        summary: `Blocked suspicious request (${evt.signature}) from ${evt.ip} on ${evt.method} ${evt.route}.`,
        classification: 'attack_blocked',
        recommendation: this.getRecommendation(evt.signature, 'attack_blocked'),
      });
    });

    if (this.timer) return;
    // Periodic lightweight audit every 2 minutes
    this.timer = setInterval(() => {
      const snap = httpSelfHealer.getInternalSnapshot();
      if (snap.memoryRssMb > 900) {
        httpSelfHealer.runCacheRepair();
        void this.dispatchAlert({
          severity: 'warning',
          errorCode: 'HIGH_MEMORY',
          route: 'node-process',
          summary: `Server RSS memory reached ${snap.memoryRssMb} MB. Stale caches were cleared automatically.`,
          classification: 'service_stalled',
          recommendation: 'Monitor memory usage and restart the server if RSS stays elevated.',
        });
      }
      // Trim dedupe map
      const now = Date.now();
      for (const [k, ts] of this.sentDedupe.entries()) {
        if (now - ts > DEDUPE_WINDOW_MS * 2) this.sentDedupe.delete(k);
      }
    }, 120_000);
    this.timer.unref?.();
  }

  getInternalSummary() {
    const snap = httpSelfHealer.getInternalSnapshot();
    const sec = intrusionBlocker.getInternalSnapshot();
    return {
      status: snap.unresolvedCount > 5 ? 'degraded' : 'healthy',
      uptimeSeconds: Math.round(process.uptime()),
      memoryRssMb: snap.memoryRssMb,
      emailsSent: this.emailsSent,
      smtpConfigured: this.getSmtpConfig().configured,
      healedCount: snap.healedCount,
      blockedCount: sec.blockedCount,
    };
  }
}

export const rootAuditor = new RootHealthAuditorAgent();
