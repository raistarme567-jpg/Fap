/**
 * Shared application constants duplicated inside backend/shared/
 * and frontend/src/shared/ so each folder deploys cleanly without cross-folder imports.
 */

export const CANONICAL_FRONTEND_URL = 'https://flameautopost.netlify.app';
export const CANONICAL_BACKEND_URL = 'https://fap-w286.onrender.com';

export const OAUTH_PLATFORM_SLUGS = [
  'facebook',
  'instagram',
  'tiktok',
  'youtube',
  'pinterest',
  'twitter',
  'threads',
  'telegram',
  'bluesky',
  'dailymotion',
  'fism',
  'reddit',
  'discord',
  'wordpress',
  'blogger',
  'vercel',
  'netlify',
  'cloudflare',
  'gamemaker',
  'uptodown',
  'unity',
  'itchio',
  'amazon-appstore',
  'unreal',
  'playfab',
  'firebase',
  'google-play',
  'gamejolt',
  'apkpure',
  'aptoide',
  'capcut',
  'samsung-store',
  'huawei-appgallery',
  'yandex-store',
  'indus-store',
  'xsolla',
  'xiaomi-getapps',
  'github',
  'gumroad',
  'adsense',
  'google-ads',
  'admob',
  'adsterra',
  'unity-ads',
] as const;

export type OAuthPlatformSlug = (typeof OAUTH_PLATFORM_SLUGS)[number];
