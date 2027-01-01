/**
 * Canonical production URL, BACKEND_URL & CORS origin configuration for Flame Auto Post (FAP).
 * Uses backend/shared/appConstants.ts so backend/ deploys cleanly without external folder imports.
 */
import { CANONICAL_BACKEND_URL, CANONICAL_FRONTEND_URL } from '../shared/appConstants';

export const DEFAULT_FRONTEND_URL = CANONICAL_FRONTEND_URL;
export const DEFAULT_BACKEND_URL = CANONICAL_BACKEND_URL;

function normalizeBaseUrl(raw?: string, fallback = DEFAULT_FRONTEND_URL): string {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return fallback;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
    }
  } catch {
    // fall back safely
  }
  return fallback;
}

export function getFrontendUrl(): string {
  return normalizeBaseUrl(process.env.FRONTEND_URL || DEFAULT_FRONTEND_URL, DEFAULT_FRONTEND_URL);
}

export const FRONTEND_URL = getFrontendUrl();

export function getBackendUrl(): string {
  const raw = (process.env.BACKEND_URL || process.env.APP_URL || '').trim();
  if (!raw) return DEFAULT_BACKEND_URL;
  return normalizeBaseUrl(raw, DEFAULT_BACKEND_URL);
}

export const BACKEND_URL = getBackendUrl();

export function getFrontendOrigin(): string {
  try {
    return new URL(getFrontendUrl()).origin;
  } catch {
    return DEFAULT_FRONTEND_URL;
  }
}

export function getBackendOrigin(): string {
  try {
    return new URL(getBackendUrl()).origin;
  } catch {
    return DEFAULT_BACKEND_URL;
  }
}

export function buildOAuthCallbackUrl(platformSlug: string): string {
  const cleanSlug = encodeURIComponent(String(platformSlug || '').trim().toLowerCase());
  return `${getBackendOrigin()}/api/auth/${cleanSlug}/callback`;
}

export function buildAccountsRedirectUrl(params: { connected?: string; error?: string }): string {
  const url = new URL(`${getFrontendOrigin()}/accounts`);
  if (params.connected) url.searchParams.set('connected', params.connected);
  if (params.error) url.searchParams.set('oauth_error', params.error.slice(0, 180));
  return url.toString();
}

export function getAllowedCorsOrigins(): Set<string> {
  const allowed = new Set<string>([
    DEFAULT_FRONTEND_URL,
    DEFAULT_BACKEND_URL,
    getFrontendOrigin(),
    getBackendOrigin(),
    'http://localhost:3000',
    'http://localhost:5173',
    'http://localhost:4173',
  ]);
  const envUrls = [
    process.env.APP_URL,
    process.env.APP_ORIGIN,
    process.env.FRONTEND_URL,
    process.env.BACKEND_URL,
  ];
  for (const raw of envUrls) {
    if (!raw) continue;
    try {
      const parsed = new URL(String(raw).trim());
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        allowed.add(parsed.origin);
      }
    } catch {
      // ignore invalid env URL
    }
  }
  return allowed;
}

export function isAllowedCorsOrigin(origin?: string): boolean {
  if (!origin) return false;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
  if (getAllowedCorsOrigins().has(parsed.origin)) return true;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(parsed.origin)) return true;
  if (parsed.hostname.endsWith('.run.app')) return true;
  return false;
}
