/**
 * Owner / Platform-Level OAuth App Credentials Store.
 *
 * Separation boundary:
 * - End-user tokens/accounts live strictly per-UID inside backend/users_data/{uid}/platform_credentials.json.
 * - Platform-level OAuth App credentials (Client ID / Client Secret used by the app itself)
 *   are read from Admin Panel DB settings first, cleanly falling back to backend/.env.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decryptSecret, encryptSecret, maskSecret } from '../creatorEcosystem';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STORE_PATH = path.resolve(__dirname, '../data/platform_oauth_config.json');

interface StoredOAuthAppRecord {
  slug: string;
  clientId: string;
  clientSecretEnc: string;
  updatedAt: string;
}

type StoreShape = Record<string, StoredOAuthAppRecord>;

function readStore(): StoreShape {
  try {
    if (!fs.existsSync(STORE_PATH)) return {};
    const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as StoreShape) : {};
  } catch {
    return {};
  }
}

function writeStore(data: StoreShape): void {
  fs.mkdirSync(path.dirname(STORE_PATH), { recursive: true });
  const tmp = `${STORE_PATH}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, STORE_PATH);
}

export function getEffectivePlatformOAuthCredentials(
  slug: string,
  envPrefix: string,
): { clientId: string; clientSecret: string; source: 'admin_db' | 'env' | 'none' } {
  const cleanSlug = String(slug || '').trim().toLowerCase();
  const dbRecord = readStore()[cleanSlug];
  if (dbRecord?.clientId && dbRecord?.clientSecretEnc) {
    try {
      const decrypted = decryptSecret(dbRecord.clientSecretEnc);
      if (decrypted) {
        return {
          clientId: dbRecord.clientId.trim(),
          clientSecret: decrypted.trim(),
          source: 'admin_db',
        };
      }
    } catch {
      // fall through to env if decryption key rotated
    }
  }
  const envId = String(process.env[`${envPrefix}_CLIENT_ID`] || '').trim();
  const envSecret = String(process.env[`${envPrefix}_CLIENT_SECRET`] || '').trim();
  if (envId && envSecret) {
    return { clientId: envId, clientSecret: envSecret, source: 'env' };
  }
  return { clientId: '', clientSecret: '', source: 'none' };
}

export function saveAdminPlatformOAuthCredentials(
  slug: string,
  clientId: string,
  clientSecret: string,
): { slug: string; clientIdHint: string; updatedAt: string } {
  const cleanSlug = String(slug || '').trim().toLowerCase();
  const store = readStore();
  const updatedAt = new Date().toISOString();
  store[cleanSlug] = {
    slug: cleanSlug,
    clientId: clientId.trim(),
    clientSecretEnc: encryptSecret(clientSecret.trim()),
    updatedAt,
  };
  writeStore(store);
  return {
    slug: cleanSlug,
    clientIdHint: maskSecret(clientId.trim()),
    updatedAt,
  };
}

export function deleteAdminPlatformOAuthCredentials(slug: string): boolean {
  const cleanSlug = String(slug || '').trim().toLowerCase();
  const store = readStore();
  if (!store[cleanSlug]) return false;
  delete store[cleanSlug];
  writeStore(store);
  return true;
}

export function listAdminPlatformOAuthSummaries(
  defs: Array<{ slug: string; label: string; envPrefix: string }>,
): Array<{
  slug: string;
  label: string;
  source: 'admin_db' | 'env' | 'none';
  configured: boolean;
  clientIdHint: string;
  updatedAt?: string;
}> {
  const store = readStore();
  return defs.map((def) => {
    const eff = getEffectivePlatformOAuthCredentials(def.slug, def.envPrefix);
    const dbRec = store[def.slug.toLowerCase()];
    return {
      slug: def.slug,
      label: def.label,
      source: eff.source,
      configured: eff.source !== 'none',
      clientIdHint: eff.clientId ? maskSecret(eff.clientId) : '',
      updatedAt: eff.source === 'admin_db' ? dbRec?.updatedAt : undefined,
    };
  });
}
