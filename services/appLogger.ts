export interface AppLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'warn' | 'error';
  method: string;
  path: string;
  statusCode: number;
  durationMs: number;
  message: string;
}

const MAX_LOGS = 250;
const logBuffer: AppLogEntry[] = [];
let seq = 0;

export function recordAppLog(entry: Omit<AppLogEntry, 'id' | 'timestamp'>): void {
  seq += 1;
  logBuffer.unshift({
    ...entry,
    id: `log_${Date.now()}_${seq}`,
    timestamp: new Date().toISOString(),
  });
  if (logBuffer.length > MAX_LOGS) {
    logBuffer.length = MAX_LOGS;
  }
}

export function getAppLogs(limit = 120): {
  logs: AppLogEntry[];
  stats: {
    total: number;
    errors: number;
    warnings: number;
    avgMs: number;
  };
} {
  const safeLimit = Math.max(1, Math.min(MAX_LOGS, limit));
  const slice = logBuffer.slice(0, safeLimit);
  let errors = 0;
  let warnings = 0;
  let sumMs = 0;
  for (const l of logBuffer) {
    if (l.level === 'error' || l.statusCode >= 500) errors += 1;
    else if (l.level === 'warn' || l.statusCode >= 400) warnings += 1;
    sumMs += l.durationMs;
  }
  return {
    logs: slice,
    stats: {
      total: logBuffer.length,
      errors,
      warnings,
      avgMs: logBuffer.length > 0 ? Math.round(sumMs / logBuffer.length) : 0,
    },
  };
}
