import crypto from 'node:crypto';
import type express from 'express';
import {
  buildAccountsRedirectUrl,
  buildOAuthCallbackUrl,
  getBackendUrl,
  getFrontendOrigin,
  getFrontendUrl,
} from '../config/appUrl';
import { encryptSecret } from '../creatorEcosystem';
import { getEffectivePlatformOAuthCredentials } from '../config/platformOAuthStore';
import { saveUserVaultRecord, type VaultCredentialRecord } from './platformVerifier';

const STATE_COOKIE_NAME = 'oauth_state_nonce';
const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 1000;

export interface OAuthPlatformDefinition {
  slug: string;
  platformId: string;
  label: string;
  envPrefix: string;
  authorizeUrl?: string;
  tokenUrl?: string;
  scope?: string;
  pkce?: boolean;
  tokenAuthStyle?: 'body' | 'basic';
  acceptJson?: boolean;
  manualTokenOnly?: boolean;
  clientIdParam?: string;
  isolatedLayer2?: boolean;
  portalUrl: string;
}

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';

export const OAUTH_PLATFORMS: OAuthPlatformDefinition[] = [
  // Social & Video (13)
  {
    slug: 'facebook',
    platformId: 'facebook',
    label: 'Facebook',
    envPrefix: 'FACEBOOK',
    authorizeUrl: 'https://www.facebook.com/v20.0/dialog/oauth',
    tokenUrl: 'https://graph.facebook.com/v20.0/oauth/access_token',
    scope: 'pages_manage_posts,pages_read_engagement,pages_show_list',
    portalUrl: 'https://developers.facebook.com/apps/',
  },
  {
    slug: 'instagram',
    platformId: 'instagram',
    label: 'Instagram',
    envPrefix: 'INSTAGRAM',
    authorizeUrl: 'https://www.facebook.com/v20.0/dialog/oauth',
    tokenUrl: 'https://graph.facebook.com/v20.0/oauth/access_token',
    scope: 'instagram_basic,instagram_content_publish,pages_show_list',
    portalUrl: 'https://developers.facebook.com/apps/',
  },
  {
    slug: 'tiktok',
    platformId: 'tiktok',
    label: 'TikTok',
    envPrefix: 'TIKTOK',
    authorizeUrl: 'https://www.tiktok.com/v2/auth/authorize/',
    tokenUrl: 'https://open.tiktokapis.com/v2/oauth/token/',
    scope: 'user.info.basic,video.upload,video.publish',
    pkce: true,
    clientIdParam: 'client_key',
    portalUrl: 'https://developers.tiktok.com/',
  },
  {
    slug: 'youtube',
    platformId: 'youtube',
    label: 'YouTube / YouTube Shorts',
    envPrefix: 'GOOGLE_YOUTUBE',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly',
    pkce: true,
    portalUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    slug: 'pinterest',
    platformId: 'pinterest',
    label: 'Pinterest',
    envPrefix: 'PINTEREST',
    authorizeUrl: 'https://www.pinterest.com/oauth/',
    tokenUrl: 'https://api.pinterest.com/v5/oauth/token',
    scope: 'boards:read,boards:write,pins:read,pins:write,user_accounts:read',
    tokenAuthStyle: 'basic',
    portalUrl: 'https://developers.pinterest.com/apps/',
  },
  {
    slug: 'twitter',
    platformId: 'x',
    label: 'X (Twitter)',
    envPrefix: 'TWITTER',
    authorizeUrl: 'https://twitter.com/i/oauth2/authorize',
    tokenUrl: 'https://api.twitter.com/2/oauth2/token',
    scope: 'tweet.read tweet.write users.read offline.access',
    pkce: true,
    tokenAuthStyle: 'basic',
    portalUrl: 'https://developer.x.com/en/portal/dashboard',
  },
  {
    slug: 'threads',
    platformId: 'threads',
    label: 'Threads',
    envPrefix: 'THREADS',
    authorizeUrl: 'https://threads.net/oauth/authorize',
    tokenUrl: 'https://graph.threads.net/oauth/access_token',
    scope: 'threads_basic,threads_content_publish',
    portalUrl: 'https://developers.facebook.com/apps/',
  },
  {
    slug: 'telegram',
    platformId: 'telegram',
    label: 'Telegram',
    envPrefix: 'TELEGRAM',
    manualTokenOnly: true,
    portalUrl: 'https://t.me/BotFather',
  },
  {
    slug: 'bluesky',
    platformId: 'bluesky',
    label: 'Bluesky',
    envPrefix: 'BLUESKY',
    manualTokenOnly: true,
    portalUrl: 'https://bsky.app/settings/app-passwords',
  },
  {
    slug: 'dailymotion',
    platformId: 'dailymotion',
    label: 'Dailymotion',
    envPrefix: 'DAILYMOTION',
    authorizeUrl: 'https://www.dailymotion.com/oauth/authorize',
    tokenUrl: 'https://api.dailymotion.com/oauth/token',
    scope: 'userinfo manage_videos read write',
    portalUrl: 'https://www.dailymotion.com/partner/embedder',
  },
  {
    slug: 'fism',
    platformId: 'fathom',
    label: 'FISM (Flame Integrative Social Media)',
    envPrefix: 'FISM',
    manualTokenOnly: true,
    portalUrl: 'https://flame-fism.web.app/',
  },
  {
    slug: 'reddit',
    platformId: 'reddit',
    label: 'Reddit',
    envPrefix: 'REDDIT',
    authorizeUrl: 'https://www.reddit.com/api/v1/authorize',
    tokenUrl: 'https://www.reddit.com/api/v1/access_token',
    scope: 'identity submit read edit',
    tokenAuthStyle: 'basic',
    portalUrl: 'https://www.reddit.com/prefs/apps',
  },
  {
    slug: 'discord',
    platformId: 'discord',
    label: 'Discord',
    envPrefix: 'DISCORD',
    authorizeUrl: 'https://discord.com/api/oauth2/authorize',
    tokenUrl: 'https://discord.com/api/oauth2/token',
    scope: 'identify guilds bot webhook.incoming',
    pkce: true,
    portalUrl: 'https://discord.com/developers/applications',
  },

  // Blogging & Web Hosting (5)
  {
    slug: 'wordpress',
    platformId: 'wordpress',
    label: 'WordPress',
    envPrefix: 'WORDPRESS',
    authorizeUrl: 'https://public-api.wordpress.com/oauth2/authorize',
    tokenUrl: 'https://public-api.wordpress.com/oauth2/token',
    scope: 'global',
    portalUrl: 'https://developer.wordpress.com/apps/',
  },
  {
    slug: 'blogger',
    platformId: 'blogger',
    label: 'Blogger',
    envPrefix: 'GOOGLE_BLOGGER',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/blogger',
    pkce: true,
    portalUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    slug: 'vercel',
    platformId: 'vercel',
    label: 'Vercel',
    envPrefix: 'VERCEL',
    authorizeUrl: 'https://vercel.com/integrations/oauthdone',
    tokenUrl: 'https://api.vercel.com/v2/oauth/access_token',
    manualTokenOnly: true,
    portalUrl: 'https://vercel.com/account/tokens',
  },
  {
    slug: 'netlify',
    platformId: 'netlify',
    label: 'Netlify',
    envPrefix: 'NETLIFY',
    authorizeUrl: 'https://app.netlify.com/authorize',
    tokenUrl: 'https://api.netlify.com/oauth/token',
    portalUrl: 'https://app.netlify.com/user/applications#personal-access-tokens',
  },
  {
    slug: 'cloudflare',
    platformId: 'cloudflarePages',
    label: 'Cloudflare Pages',
    envPrefix: 'CLOUDFLARE',
    manualTokenOnly: true,
    portalUrl: 'https://dash.cloudflare.com/profile/api-tokens',
  },

  // Game Engines, Publishing & App Stores (21 — covers items 19-38 including unity & itchio)
  {
    slug: 'gamemaker',
    platformId: 'gamemaker',
    label: 'GameMaker Profile & Store',
    envPrefix: 'GAMEMAKER',
    manualTokenOnly: true,
    portalUrl: 'https://gamemaker.io/',
  },
  {
    slug: 'uptodown',
    platformId: 'uptodown',
    label: 'Uptodown Developer Profile',
    envPrefix: 'UPTODOWN',
    manualTokenOnly: true,
    portalUrl: 'https://developers.uptodown.com/',
  },
  {
    slug: 'unity',
    platformId: 'unity',
    label: 'Unity (Unity.io / Cloud)',
    envPrefix: 'UNITY',
    manualTokenOnly: true,
    portalUrl: 'https://cloud.unity.com/',
  },
  {
    slug: 'itchio',
    platformId: 'itchio',
    label: 'itch.io',
    envPrefix: 'ITCHIO',
    authorizeUrl: 'https://itch.io/user/oauth',
    tokenUrl: 'https://itch.io/api/1/oauth/token',
    scope: 'profile:me profile:games',
    portalUrl: 'https://itch.io/user/settings/oauth-apps',
  },
  {
    slug: 'amazon-appstore',
    platformId: 'amazonStore',
    label: 'Amazon Appstore',
    envPrefix: 'AMAZON_APPSTORE',
    authorizeUrl: 'https://www.amazon.com/ap/oa',
    tokenUrl: 'https://api.amazon.com/auth/o2/token',
    scope: 'appstore::apps:readwrite',
    portalUrl: 'https://developer.amazon.com/apps-and-games',
  },
  {
    slug: 'unreal',
    platformId: 'unreal',
    label: 'Unreal Engine (Epic Games)',
    envPrefix: 'EPIC_UNREAL',
    authorizeUrl: 'https://www.epicgames.com/id/authorize',
    tokenUrl: 'https://api.epicgames.dev/epic/oauth/v2/token',
    scope: 'basic_profile',
    tokenAuthStyle: 'basic',
    portalUrl: 'https://dev.epicgames.com/portal/',
  },
  {
    slug: 'playfab',
    platformId: 'playcloud',
    label: 'PlayFab / PlayCloud Engine',
    envPrefix: 'PLAYFAB',
    manualTokenOnly: true,
    portalUrl: 'https://developer.playfab.com/',
  },
  {
    slug: 'firebase',
    platformId: 'firebaseManager',
    label: 'Firebase Project Manager (User Layer-2)',
    envPrefix: 'USER_FIREBASE',
    manualTokenOnly: true,
    isolatedLayer2: true,
    portalUrl: 'https://console.firebase.google.com/',
  },
  {
    slug: 'google-play',
    platformId: 'googlePlayConsole',
    label: 'Google Play Console',
    envPrefix: 'GOOGLE_PLAY',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/androidpublisher',
    pkce: true,
    portalUrl: 'https://play.google.com/console/developers',
  },
  {
    slug: 'gamejolt',
    platformId: 'gamejolt',
    label: 'Game Jolt',
    envPrefix: 'GAMEJOLT',
    manualTokenOnly: true,
    portalUrl: 'https://gamejolt.com/dashboard/games',
  },
  {
    slug: 'apkpure',
    platformId: 'apkpure',
    label: 'APKPure Developer',
    envPrefix: 'APKPURE',
    manualTokenOnly: true,
    portalUrl: 'https://developer.apkpure.com/',
  },
  {
    slug: 'aptoide',
    platformId: 'aptoide',
    label: 'Aptoide (Catappult)',
    envPrefix: 'APTOIDE',
    manualTokenOnly: true,
    portalUrl: 'https://connect.aptoide.com/',
  },
  {
    slug: 'capcut',
    platformId: 'capcut',
    label: 'CapCut',
    envPrefix: 'CAPCUT',
    authorizeUrl: 'https://open.capcut.com/oauth/authorize',
    tokenUrl: 'https://open.capcut.com/oauth/token',
    scope: 'user.info template.read',
    pkce: true,
    clientIdParam: 'client_key',
    portalUrl: 'https://open.capcut.com/',
  },
  {
    slug: 'samsung-store',
    platformId: 'samsungStore',
    label: 'Samsung Galaxy Store',
    envPrefix: 'SAMSUNG_STORE',
    manualTokenOnly: true,
    portalUrl: 'https://seller.samsungapps.com/',
  },
  {
    slug: 'huawei-appgallery',
    platformId: 'huaweiStore',
    label: 'Huawei AppGallery',
    envPrefix: 'HUAWEI_APPGALLERY',
    manualTokenOnly: true,
    portalUrl: 'https://developer.huawei.com/consumer/en/console',
  },
  {
    slug: 'yandex-store',
    platformId: 'yandexStore',
    label: 'Yandex App Store',
    envPrefix: 'YANDEX_STORE',
    authorizeUrl: 'https://oauth.yandex.com/authorize',
    tokenUrl: 'https://oauth.yandex.com/token',
    scope: 'login:info',
    portalUrl: 'https://oauth.yandex.com/',
  },
  {
    slug: 'indus-store',
    platformId: 'indusStore',
    label: 'Indus App Store',
    envPrefix: 'INDUS_STORE',
    manualTokenOnly: true,
    portalUrl: 'https://developer.indusappstore.com/',
  },
  {
    slug: 'xsolla',
    platformId: 'xsolla',
    label: 'Xsolla',
    envPrefix: 'XSOLLA',
    manualTokenOnly: true,
    portalUrl: 'https://publisher.xsolla.com/',
  },
  {
    slug: 'xiaomi-getapps',
    platformId: 'xiaomiStore',
    label: 'Xiaomi GetApps',
    envPrefix: 'XIAOMI_GETAPPS',
    manualTokenOnly: true,
    portalUrl: 'https://global.developer.mi.com/',
  },
  {
    slug: 'github',
    platformId: 'githubReleases',
    label: 'GitHub Releases',
    envPrefix: 'GITHUB',
    authorizeUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    scope: 'read:user repo',
    acceptJson: true,
    portalUrl: 'https://github.com/settings/developers',
  },
  {
    slug: 'gumroad',
    platformId: 'gumroad',
    label: 'Gumroad Store',
    envPrefix: 'GUMROAD',
    authorizeUrl: 'https://gumroad.com/oauth/authorize',
    tokenUrl: 'https://api.gumroad.com/oauth/token',
    scope: 'view_profile edit_products view_sales',
    portalUrl: 'https://app.gumroad.com/settings/advanced',
  },

  // Monetization & Ad Networks (5)
  {
    slug: 'adsense',
    platformId: 'googleAdsense',
    label: 'Google AdSense',
    envPrefix: 'GOOGLE_ADSENSE',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/adsense.readonly',
    pkce: true,
    portalUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    slug: 'google-ads',
    platformId: 'googleAds',
    label: 'Google Ads',
    envPrefix: 'GOOGLE_ADS',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/adwords',
    pkce: true,
    portalUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    slug: 'admob',
    platformId: 'googleAdmob',
    label: 'Google AdMob',
    envPrefix: 'GOOGLE_ADMOB',
    authorizeUrl: GOOGLE_AUTH_URL,
    tokenUrl: GOOGLE_TOKEN_URL,
    scope: 'https://www.googleapis.com/auth/admob.readonly',
    pkce: true,
    portalUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    slug: 'adsterra',
    platformId: 'adsterra',
    label: 'Adsterra Network',
    envPrefix: 'ADSTERRA',
    manualTokenOnly: true,
    portalUrl: 'https://publishers.adsterra.com/',
  },
  {
    slug: 'unity-ads',
    platformId: 'unityAds',
    label: 'Unity Ads Monetize',
    envPrefix: 'UNITY_ADS',
    manualTokenOnly: true,
    portalUrl: 'https://dashboard.unity3d.com/',
  },
];

// Build lookup map supporting both canonical slugs and frontend PlatformId aliases
const PLATFORM_LOOKUP = new Map<string, OAuthPlatformDefinition>();
for (const def of OAUTH_PLATFORMS) {
  PLATFORM_LOOKUP.set(def.slug.toLowerCase(), def);
  PLATFORM_LOOKUP.set(def.platformId.toLowerCase(), def);
}

interface PendingOAuthState {
  nonceHash: string;
  slug: string;
  platformId: string;
  uid?: string;
  codeVerifier?: string;
  expiresAt: number;
}

const g = globalThis as typeof globalThis & {
  __fapOAuthStates?: Map<string, PendingOAuthState>;
};
const pendingStates = (g.__fapOAuthStates ??= new Map<string, PendingOAuthState>());

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function parseCookies(header?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function createState(slug: string, platformId: string, uid?: string, codeVerifier?: string) {
  const now = Date.now();
  for (const [k, entry] of pendingStates.entries()) {
    if (entry.expiresAt <= now) pendingStates.delete(k);
  }
  while (pendingStates.size >= MAX_PENDING_STATES) {
    const oldest = pendingStates.keys().next().value;
    if (!oldest) break;
    pendingStates.delete(oldest);
  }
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  pendingStates.set(state, {
    nonceHash: sha256Hex(nonce),
    slug,
    platformId,
    uid,
    codeVerifier,
    expiresAt: now + STATE_TTL_MS,
  });
  return { state, nonce };
}

function consumeState(
  incomingState: string | undefined,
  cookieNonce: string | undefined,
  expectedSlug: string,
): PendingOAuthState | null {
  if (!incomingState || !cookieNonce) return null;
  const entry = pendingStates.get(incomingState);
  if (!entry) return null;
  pendingStates.delete(incomingState); // Single-use
  if (entry.expiresAt <= Date.now()) return null;
  if (entry.slug !== expectedSlug) return null;
  const expectedBuf = Buffer.from(entry.nonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return null;
  }
  return entry;
}

function getProviderCredentials(def: OAuthPlatformDefinition): {
  clientId: string;
  clientSecret: string;
  source: 'admin_db' | 'env' | 'none';
} {
  if (def.isolatedLayer2) return { clientId: '', clientSecret: '', source: 'none' };
  return getEffectivePlatformOAuthCredentials(def.slug, def.envPrefix);
}

function renderCallbackPage(params: {
  ok: boolean;
  slug: string;
  redirectUrl: string;
  error?: string;
}): string {
  const payload = params.ok
    ? { type: 'OAUTH_AUTH_SUCCESS', platform: params.slug }
    : { type: 'OAUTH_AUTH_ERROR', platform: params.slug, error: params.error || 'OAuth failed' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const safeRedirect = JSON.stringify(params.redirectUrl).replace(/</g, '\\u003c');
  const safeTitle = params.ok ? 'Connection Complete' : 'Connection Failed';
  const safeBody = params.ok
    ? `Connected ${params.slug}. Redirecting back to Flame Auto Post...`
    : `Could not complete connection for ${params.slug}. Redirecting back to Accounts...`;
  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>${safeTitle}</title></head>
  <body style="font-family:system-ui,sans-serif;padding:32px;text-align:center;">
    <script>
      (function () {
        var msg = ${safeJson};
        var redirectTo = ${safeRedirect};
        var allowedOrigin = ${JSON.stringify(getFrontendOrigin()).replace(/</g, '\\u003c')};
        if (window.opener) {
          try {
            window.opener.postMessage(msg, window.location.origin === allowedOrigin ? allowedOrigin : window.location.origin);
          } catch (e) {}
          window.close();
        } else {
          window.location.href = redirectTo;
        }
      })();
    </script>
    <p>${safeBody}</p>
  </body>
</html>`;
}

export function registerOAuthRoutes(
  app: express.Express,
  deps: {
    verifyOptionalUserUid: (req: express.Request) => Promise<string | undefined>;
  },
): void {
  // List all 44 OAuth platform entries (43 integrations) with canonical origin & callback URLs
  app.get('/api/auth/platforms', (_req, res) => {
    const origin = getFrontendOrigin();
    const platforms = OAUTH_PLATFORMS.map((def) => {
      const { clientId, clientSecret } = getProviderCredentials(def);
      const configured = !def.isolatedLayer2 && Boolean(def.authorizeUrl && def.tokenUrl && clientId && clientSecret);
      return {
        slug: def.slug,
        platformId: def.platformId,
        label: def.label,
        origin,
        redirectUri: buildOAuthCallbackUrl(def.slug),
        callbackPath: `/api/auth/${def.slug}/callback`,
        scope: def.scope || '',
        oauthConfigured: configured,
        manualTokenOnly: Boolean(def.manualTokenOnly),
        isolatedLayer2: Boolean(def.isolatedLayer2),
        portalUrl: def.portalUrl,
      };
    });
    res.json({
      ok: true,
      frontendUrl: getFrontendUrl(),
      backendUrl: getBackendUrl(),
      origin,
      count: platforms.length,
      platforms,
    });
  });

  // Start OAuth Authorization flow for any of the 44 platform slugs
  app.get('/api/auth/:platform', async (req, res, next) => {
    const rawKey = String(req.params.platform || '').trim().toLowerCase();
    // Avoid swallowing /api/auth/role or /api/auth/platforms
    if (rawKey === 'role' || rawKey === 'platforms') {
      next();
      return;
    }
    const def = PLATFORM_LOOKUP.get(rawKey);
    if (!def) {
      res.status(404).json({
        ok: false,
        error: `Unsupported OAuth platform slug: "${rawKey}".`,
        frontendUrl: getFrontendUrl(),
      });
      return;
    }

    const origin = getFrontendOrigin();
    const redirectUri = buildOAuthCallbackUrl(def.slug);

    if (def.isolatedLayer2) {
      res.status(400).json({
        ok: false,
        configured: false,
        platform: def.slug,
        origin,
        redirectUri,
        isolatedLayer2: true,
        message: 'Connect your own Firebase project manually in the Firebase Project Manager panel (strict Layer-2 isolation).',
      });
      return;
    }

    const { clientId, clientSecret } = getProviderCredentials(def);
    if (!def.authorizeUrl || !def.tokenUrl || !clientId || !clientSecret) {
      res.status(400).json({
        ok: false,
        configured: false,
        platform: def.slug,
        platformId: def.platformId,
        origin,
        redirectUri,
        callbackPath: `/api/auth/${def.slug}/callback`,
        requiredEnv: [`${def.envPrefix}_CLIENT_ID`, `${def.envPrefix}_CLIENT_SECRET`],
        portalUrl: def.portalUrl,
        message: def.manualTokenOnly
          ? `${def.label} uses API Key / Auth Token connection in Accounts. Origin: ${origin}, Callback: ${redirectUri}.`
          : `Set ${def.envPrefix}_CLIENT_ID and ${def.envPrefix}_CLIENT_SECRET on the server (or paste your credentials in Accounts) with Redirect URI ${redirectUri}.`,
      });
      return;
    }

    const uid = await deps.verifyOptionalUserUid(req);
    const pkce = def.pkce ? createPkcePair() : undefined;
    const { state, nonce } = createState(def.slug, def.platformId, uid, pkce?.verifier);

    res.cookie(STATE_COOKIE_NAME, nonce, {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: `/api/auth/${def.slug}/callback`,
      maxAge: STATE_TTL_MS,
    });

    const authUrl = new URL(def.authorizeUrl);
    authUrl.searchParams.set(def.clientIdParam || 'client_id', clientId);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('response_type', 'code');
    if (def.scope) authUrl.searchParams.set('scope', def.scope);
    authUrl.searchParams.set('state', state);
    if (pkce) {
      authUrl.searchParams.set('code_challenge', pkce.challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
    }
    if (def.authorizeUrl === GOOGLE_AUTH_URL) {
      authUrl.searchParams.set('access_type', 'offline');
      authUrl.searchParams.set('prompt', 'consent');
    }

    if (String(req.query.redirect || '') === '1') {
      res.redirect(authUrl.toString());
      return;
    }
    res.json({
      ok: true,
      configured: true,
      platform: def.slug,
      origin,
      redirectUri,
      url: authUrl.toString(),
    });
  });

  // OAuth Callback handler (both with and without trailing slash)
  const handleCallback: express.RequestHandler = async (req, res) => {
    const rawKey = String(req.params.platform || '').trim().toLowerCase();
    const def = PLATFORM_LOOKUP.get(rawKey);
    if (!def) {
      res.status(404).send(
        renderCallbackPage({
          ok: false,
          slug: rawKey || 'unknown',
          redirectUrl: buildAccountsRedirectUrl({ error: 'unsupported_platform' }),
          error: 'Unsupported platform',
        }),
      );
      return;
    }

    const cookiePath = `/api/auth/${def.slug}/callback`;
    const cookies = parseCookies(req.headers.cookie);
    const cookieNonce = cookies[STATE_COOKIE_NAME];
    res.clearCookie(STATE_COOKIE_NAME, {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: cookiePath,
    });

    const providerError = String(req.query.error || '').trim();
    if (providerError) {
      res.status(400).send(
        renderCallbackPage({
          ok: false,
          slug: def.slug,
          redirectUrl: buildAccountsRedirectUrl({ error: providerError }),
          error: providerError,
        }),
      );
      return;
    }

    const state = typeof req.query.state === 'string' ? req.query.state : undefined;
    const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
    const pending = consumeState(state, cookieNonce, def.slug);
    if (!pending || !code) {
      res.status(400).send(
        renderCallbackPage({
          ok: false,
          slug: def.slug,
          redirectUrl: buildAccountsRedirectUrl({ error: 'invalid_state_or_code' }),
          error: 'Invalid or expired OAuth state/code.',
        }),
      );
      return;
    }

    const { clientId, clientSecret } = getProviderCredentials(def);
    if (!def.tokenUrl || !clientId || !clientSecret) {
      res.status(400).send(
        renderCallbackPage({
          ok: false,
          slug: def.slug,
          redirectUrl: buildAccountsRedirectUrl({ error: 'provider_not_configured' }),
          error: 'Server OAuth credentials are not configured for this platform.',
        }),
      );
      return;
    }

    const redirectUri = buildOAuthCallbackUrl(def.slug);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);

    try {
      const form = new URLSearchParams();
      form.set('grant_type', 'authorization_code');
      form.set('code', code);
      form.set('redirect_uri', redirectUri);
      if (pending.codeVerifier) {
        form.set('code_verifier', pending.codeVerifier);
      }

      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
      };
      if (def.acceptJson) headers['Accept'] = 'application/json';
      if (def.tokenAuthStyle === 'basic') {
        const basic = Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64');
        headers['Authorization'] = `Basic ${basic}`;
      } else {
        form.set(def.clientIdParam || 'client_id', clientId);
        form.set('client_secret', clientSecret);
      }

      const tokenRes = await fetch(def.tokenUrl, {
        method: 'POST',
        headers,
        body: form.toString(),
        signal: controller.signal,
      });

      const rawText = await tokenRes.text();
      let tokenJson: Record<string, unknown> = {};
      try {
        tokenJson = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        const asParams = new URLSearchParams(rawText);
        tokenJson = Object.fromEntries(asParams.entries());
      }

      const accessToken = String(tokenJson.access_token || '').trim();
      if (!tokenRes.ok || !accessToken) {
        res.status(400).send(
          renderCallbackPage({
            ok: false,
            slug: def.slug,
            redirectUrl: buildAccountsRedirectUrl({ error: 'token_exchange_failed' }),
            error: String(tokenJson.error_description || tokenJson.error || 'Token exchange failed.'),
          }),
        );
        return;
      }

      // Encrypt & persist tokens in server vault if callback is bound to an authenticated user
      if (pending.uid) {
        const nowIso = new Date().toISOString();
        const maskedToken = accessToken.length > 4 ? `••••${accessToken.slice(-4)}` : '••••';
        const record: VaultCredentialRecord = {
          accountKey: `${def.platformId}:oauth`,
          platform: def.platformId,
          authMode: 'direct',
          displayName: `${def.label} (OAuth)`,
          handle: `@${def.slug}`,
          externalId: `${def.slug}_oauth`,
          authTokenEnc: encryptSecret(accessToken),
          clientIdEnc: encryptSecret(clientId),
          clientSecretEnc: encryptSecret(clientSecret),
          maskedToken,
          clientIdHint: clientId.length > 6 ? `${clientId.slice(0, 4)}…${clientId.slice(-2)}` : '••••',
          hasClientId: true,
          hasClientSecret: true,
          hasAuthToken: true,
          connected: true,
          isRealVerified: true,
          verificationNote: `Connected via server OAuth callback (${redirectUri}).`,
          connectedAt: nowIso,
          lastVerifiedAt: nowIso,
        };
        saveUserVaultRecord(pending.uid, record);
      }

      res.status(200).send(
        renderCallbackPage({
          ok: true,
          slug: def.slug,
          redirectUrl: buildAccountsRedirectUrl({ connected: def.slug }),
        }),
      );
    } catch {
      res.status(500).send(
        renderCallbackPage({
          ok: false,
          slug: def.slug,
          redirectUrl: buildAccountsRedirectUrl({ error: 'token_exchange_error' }),
          error: 'Could not reach the OAuth provider token endpoint.',
        }),
      );
    } finally {
      clearTimeout(timeout);
    }
  };

  app.get('/api/auth/:platform/callback', handleCallback);
  app.get('/api/auth/:platform/callback/', handleCallback);
}
