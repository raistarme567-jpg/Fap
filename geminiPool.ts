import { GoogleGenAI } from '@google/genai';

export interface GeminiSlotStatus {
  slot: number;
  envName: string;
  configured: boolean;
  maskedHint: string;
  health: 'ready' | 'unconfigured' | 'error' | 'rate-limited';
  lastCheckedAt: string | null;
  lastError?: string;
}

const SLOT_ENV_NAMES = [
  'GEMINI_API_KEY',
  'GEMINI_API_KEY_2',
  'GEMINI_API_KEY_3',
  'GEMINI_API_KEY_4',
  'GEMINI_API_KEY_5',
];

const slotHealthMap = new Map<number, { health: GeminiSlotStatus['health']; lastCheckedAt: string; lastError?: string }>();

function getConfiguredKeys(maxSlots = 5): { slot: number; envName: string; key: string }[] {
  const out: { slot: number; envName: string; key: string }[] = [];
  for (let i = 0; i < Math.min(SLOT_ENV_NAMES.length, maxSlots); i++) {
    const envName = SLOT_ENV_NAMES[i];
    const key = (process.env[envName] || '').trim();
    if (key) out.push({ slot: i + 1, envName, key });
  }
  return out;
}

export function getPoolStatus(allowedSlots = 1): GeminiSlotStatus[] {
  return SLOT_ENV_NAMES.map((envName, idx) => {
    const slot = idx + 1;
    const raw = (process.env[envName] || '').trim();
    const configured = Boolean(raw);
    const cached = slotHealthMap.get(slot);
    const maskedHint = configured
      ? `${raw.slice(0, 4)}••••${raw.slice(-4)}`
      : 'Not set in Secrets';
    const health: GeminiSlotStatus['health'] = !configured
      ? 'unconfigured'
      : cached?.health || 'ready';
    return {
      slot,
      envName,
      configured,
      maskedHint: slot <= allowedSlots || configured ? maskedHint : 'Locked',
      health,
      lastCheckedAt: cached?.lastCheckedAt || null,
      lastError: cached?.lastError,
    };
  });
}

export function getConfiguredSlotCount(): number {
  return getConfiguredKeys(5).length;
}

export async function verifySingleSlot(slotNumber: number): Promise<GeminiSlotStatus> {
  const idx = slotNumber - 1;
  if (idx < 0 || idx >= SLOT_ENV_NAMES.length) {
    return {
      slot: slotNumber,
      envName: 'UNKNOWN',
      configured: false,
      maskedHint: 'Invalid slot',
      health: 'unconfigured',
      lastCheckedAt: new Date().toISOString(),
    };
  }
  const envName = SLOT_ENV_NAMES[idx];
  const raw = (process.env[envName] || '').trim();
  const checkedAt = new Date().toISOString();
  if (!raw) {
    slotHealthMap.set(slotNumber, { health: 'unconfigured', lastCheckedAt: checkedAt });
    return getPoolStatus(5)[idx];
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    let resp: Response;
    try {
      resp = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(raw)}`,
        {
          method: 'GET',
          signal: controller.signal,
          headers: { 'User-Agent': 'aistudio-build' },
        },
      );
    } finally {
      clearTimeout(timer);
    }
    if (resp.ok) {
      slotHealthMap.set(slotNumber, { health: 'ready', lastCheckedAt: checkedAt });
    } else if (resp.status === 429) {
      slotHealthMap.set(slotNumber, {
        health: 'rate-limited',
        lastCheckedAt: checkedAt,
        lastError: 'Rate limited by Gemini API (429).',
      });
    } else {
      slotHealthMap.set(slotNumber, {
        health: 'error',
        lastCheckedAt: checkedAt,
        lastError: resp.status === 400 || resp.status === 403 ? 'Invalid Gemini API Key' : `Upstream status ${resp.status}`,
      });
    }
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    const msg = isTimeout ? 'Validation timed out after 8 seconds.' : err instanceof Error ? err.message : 'Verification failed';
    slotHealthMap.set(slotNumber, {
      health: 'error',
      lastCheckedAt: checkedAt,
      lastError: msg.slice(0, 140),
    });
  }
  return getPoolStatus(5)[idx];
}

/**
 * Runs a Gemini generation function with automatic failover across all configured
 * server-side slots up to `allowedSlots` (1 by default, up to 5 once approved).
 */
export async function runWithGeminiFailover<T>(
  allowedSlots: number,
  fn: (ai: GoogleGenAI, slotUsed: number) => Promise<T>,
): Promise<{ result: T; slotUsed: number; failedOver: boolean }> {
  const keys = getConfiguredKeys(allowedSlots);
  // If user requested slot 1 and only slot 2+ exists, check fallback gracefully
  const candidates = keys.length > 0 ? keys : getConfiguredKeys(1);
  if (candidates.length === 0) {
    throw new Error('GEMINI_API_KEY is not configured in server Secrets.');
  }

  let lastError: unknown = null;
  for (let i = 0; i < candidates.length; i++) {
    const entry = candidates[i];
    try {
      const ai = new GoogleGenAI({
        apiKey: entry.key,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      const result = await fn(ai, entry.slot);
      slotHealthMap.set(entry.slot, { health: 'ready', lastCheckedAt: new Date().toISOString() });
      return { result, slotUsed: entry.slot, failedOver: i > 0 };
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      const rateLimited = msg.includes('429') || msg.includes('RESOURCE_EXHAUSTED');
      slotHealthMap.set(entry.slot, {
        health: rateLimited ? 'rate-limited' : 'error',
        lastCheckedAt: new Date().toISOString(),
        lastError: msg.slice(0, 140),
      });
      // Continue automatically to next slot if available
    }
  }
  throw lastError instanceof Error ? lastError : new Error('All configured Gemini API slots failed.');
}
