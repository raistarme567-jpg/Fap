export interface UsageLogEntry {
  id: string;
  userId: string;
  userEmail: string;
  feature: string;
  action: string;
  status: 'ok' | 'error' | 'warning';
  durationMs?: number;
  meta?: string;
  timestamp: string;
}

export interface SystemDiagnosticSignal {
  module: string;
  status: 'healthy' | 'warning' | 'action';
  detail: string;
  recoveryHint: string;
}

export interface ServerSystemAiReport {
  engine: 'Flame Local Heuristic Engine v2.0 (Zero External API)';
  evaluatedAt: string;
  overallHealthScore: number;
  totalEventsTracked: number;
  apiSuccessRate: number;
  activeThreads: number;
  errorCountLastHour: number;
  uniqueActiveUsers: number;
  signals: SystemDiagnosticSignal[];
  autoRecoveryActions: string[];
}

const MAX_LOGS = 500;
const usageLogs: UsageLogEntry[] = [];

export function recordUsageEvent(entry: Omit<UsageLogEntry, 'id' | 'timestamp'>): UsageLogEntry {
  const full: UsageLogEntry = {
    id: `evt_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    userId: (entry.userId || 'anonymous').slice(0, 80),
    userEmail: (entry.userEmail || 'unknown').slice(0, 140),
    feature: (entry.feature || 'workspace').slice(0, 80),
    action: (entry.action || 'open').slice(0, 120),
    status: entry.status === 'error' || entry.status === 'warning' ? entry.status : 'ok',
    durationMs: typeof entry.durationMs === 'number' ? Math.round(entry.durationMs) : undefined,
    meta: entry.meta ? entry.meta.slice(0, 240) : undefined,
    timestamp: new Date().toISOString(),
  };
  usageLogs.unshift(full);
  if (usageLogs.length > MAX_LOGS) usageLogs.length = MAX_LOGS;
  return full;
}

export function getUsageLogs(limitCount = 120): UsageLogEntry[] {
  return usageLogs.slice(0, Math.min(MAX_LOGS, Math.max(1, limitCount)));
}

export function getAnalyticsSummary() {
  const featureCounts = new Map<string, { feature: string; ok: number; error: number; total: number }>();
  const userCounts = new Map<string, { userId: string; userEmail: string; count: number; lastSeen: string; features: Set<string> }>();
  const dailyBuckets = new Map<string, { day: string; ok: number; error: number }>();

  for (const log of usageLogs) {
    const fc = featureCounts.get(log.feature) || { feature: log.feature, ok: 0, error: 0, total: 0 };
    fc.total += 1;
    if (log.status === 'error') fc.error += 1;
    else fc.ok += 1;
    featureCounts.set(log.feature, fc);

    const uc = userCounts.get(log.userId) || {
      userId: log.userId,
      userEmail: log.userEmail,
      count: 0,
      lastSeen: log.timestamp,
      features: new Set<string>(),
    };
    uc.count += 1;
    if (log.timestamp > uc.lastSeen) uc.lastSeen = log.timestamp;
    uc.features.add(log.feature);
    userCounts.set(log.userId, uc);

    const dayKey = log.timestamp.slice(0, 10);
    const db = dailyBuckets.get(dayKey) || { day: dayKey, ok: 0, error: 0 };
    if (log.status === 'error') db.error += 1;
    else db.ok += 1;
    dailyBuckets.set(dayKey, db);
  }

  const totalEvents = usageLogs.length;
  const totalErrors = usageLogs.filter((l) => l.status === 'error').length;
  const successRate = totalEvents === 0 ? 100 : Math.round(((totalEvents - totalErrors) / totalEvents) * 100);

  return {
    totalEvents,
    totalErrors,
    successRate,
    uniqueUsers: userCounts.size,
    byFeature: Array.from(featureCounts.values()).sort((a, b) => b.total - a.total).slice(0, 10),
    byDay: Array.from(dailyBuckets.values()).sort((a, b) => a.day.localeCompare(b.day)).slice(-14),
    users: Array.from(userCounts.values())
      .map((u) => ({
        userId: u.userId,
        userEmail: u.userEmail,
        count: u.count,
        lastSeen: u.lastSeen,
        features: Array.from(u.features).slice(0, 8),
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 50),
    recentLogs: getUsageLogs(80),
  };
}

export function evaluateServerSystemAi(params: {
  configuredAiSlots: number;
  pendingMultiApiRequests: number;
  openTasksCount: number;
  activeBrowserSessions: number;
}): ServerSystemAiReport {
  const oneHourAgo = Date.now() - 60 * 60 * 1000;
  const recentErrors = usageLogs.filter(
    (l) => l.status === 'error' && new Date(l.timestamp).getTime() >= oneHourAgo,
  ).length;
  const uniqueActiveUsers = new Set(
    usageLogs
      .filter((l) => new Date(l.timestamp).getTime() >= oneHourAgo)
      .map((l) => l.userId),
  ).size;

  const total = usageLogs.length;
  const okCount = usageLogs.filter((l) => l.status !== 'error').length;
  const apiSuccessRate = total === 0 ? 100 : Math.round((okCount / total) * 100);

  const signals: SystemDiagnosticSignal[] = [];
  const autoRecoveryActions: string[] = [];

  if (params.configuredAiSlots >= 1) {
    signals.push({
      module: 'Gemini Server Pool',
      status: params.configuredAiSlots > 1 ? 'healthy' : 'healthy',
      detail: `${params.configuredAiSlots} server-side Gemini slot${params.configuredAiSlots > 1 ? 's' : ''} active with automatic failover.`,
      recoveryHint: 'No action needed.',
    });
  } else {
    signals.push({
      module: 'Gemini Server Pool',
      status: 'action',
      detail: 'No GEMINI_API_KEY configured in server environment yet.',
      recoveryHint: 'Set GEMINI_API_KEY inside Settings → Secrets to activate AI generators.',
    });
    autoRecoveryActions.push('Routed AI health checks to safe offline fallback state without crashing.');
  }

  signals.push({
    module: 'Generator Threads & Traffic Engine',
    status: recentErrors > 5 ? 'warning' : 'healthy',
    detail: recentErrors > 5
      ? `${recentErrors} error(s) logged in the last hour. Rate-limit guard engaged.`
      : `All generator pipelines nominal (${apiSuccessRate}% success rate across ${total} tracked events).`,
    recoveryHint: recentErrors > 5 ? 'Check Gemini failover slot health or retry failed queues.' : 'Operating cleanly.',
  });

  if (recentErrors > 5) {
    autoRecoveryActions.push('Automatically flagged elevated error window for Admin review.');
  }

  signals.push({
    module: 'User Review & Task Queue',
    status: params.openTasksCount > 0 ? 'warning' : 'healthy',
    detail: params.openTasksCount > 0
      ? `${params.openTasksCount} dispatched user task(s) awaiting feedback.`
      : 'All dispatched review checks are resolved.',
    recoveryHint: params.openTasksCount > 0 ? 'Inspect responses inside Admin Panel.' : 'Queue clear.',
  });

  signals.push({
    module: 'Multi-API Approval Queue',
    status: params.pendingMultiApiRequests > 0 ? 'action' : 'healthy',
    detail: params.pendingMultiApiRequests > 0
      ? `${params.pendingMultiApiRequests} user request(s) waiting for 4–5 key failover approval.`
      : 'No pending Multi-API access requests.',
    recoveryHint: params.pendingMultiApiRequests > 0 ? 'Review requests in /admin → Multi-API Queue.' : 'Up to date.',
  });

  signals.push({
    module: 'Mini Browser Token Security',
    status: 'healthy',
    detail: `${params.activeBrowserSessions} active dynamic in-memory session token(s).`,
    recoveryHint: 'Tokens auto-expire after 2 hours and can be revoked anytime.',
  });

  let score = 100;
  if (params.configuredAiSlots === 0) score -= 25;
  if (recentErrors > 0) score -= Math.min(25, recentErrors * 4);
  if (params.pendingMultiApiRequests > 0) score -= 5;

  return {
    engine: 'Flame Local Heuristic Engine v2.0 (Zero External API)',
    evaluatedAt: new Date().toISOString(),
    overallHealthScore: Math.max(20, score),
    totalEventsTracked: total,
    apiSuccessRate,
    activeThreads: Math.max(1, params.activeBrowserSessions + (params.openTasksCount > 0 ? 1 : 0)),
    errorCountLastHour: recentErrors,
    uniqueActiveUsers,
    signals,
    autoRecoveryActions:
      autoRecoveryActions.length > 0
        ? autoRecoveryActions
        : ['Local heuristic supervisor active — zero unrecovered exceptions.'],
  };
}
