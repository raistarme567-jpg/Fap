import express from 'express';
import { getFrontendUrl } from '../config/appUrl';
import {
  deleteSocialAutomation,
  generateSmartCommentReply,
  loadUserAutoManagerState,
  runGameMakerPipelineCycle,
  runSocialAutomationCycle,
  sanitizeStateForClient,
  saveUserAutoManagerState,
  selfHealContentMetadata,
  startAutoManagerScheduler,
  upsertSocialAutomation,
  verifyAndSaveGameService,
  type AiDeps,
  type GameServiceKey,
  type SocialManagerPlatform,
} from './autoManagerEngine';

interface RouteDeps extends AiDeps {
  verifyUser: (req: express.Request) => Promise<{ ok: boolean; uid?: string; email?: string; error?: string }>;
}

const VALID_PLATFORMS: SocialManagerPlatform[] = [
  'youtube',
  'youtubeShorts',
  'instagram',
  'facebook',
  'telegram',
];

const VALID_SERVICES: GameServiceKey[] = ['fameModel', 'darkCreate', 'flameAppStore'];

export function registerAutoManagerRoutes(app: express.Express, deps: RouteDeps) {
  const requireAuth = async (
    req: express.Request,
    res: express.Response,
  ): Promise<{ uid: string; email?: string } | null> => {
    const check = await deps.verifyUser(req).catch(() => ({ ok: false, uid: undefined, email: undefined }));
    if (!check.ok || !check.uid) {
      res.status(401).json({ error: 'Please sign in to access Auto Manager.' });
      return null;
    }
    return { uid: check.uid, email: check.email };
  };

  // Start background autonomous scheduler loop once
  startAutoManagerScheduler({ createInteraction: deps.createInteraction });

  // Load full per-UID state (encrypted secrets stripped!)
  app.get('/api/auto-manager/state', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const state = loadUserAutoManagerState(auth.uid);
      res.json({ ok: true, state: sanitizeStateForClient(state) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed loading Auto Manager state.' });
    }
  });

  // Save / Create / Update Social Automation (max 5 per platform)
  app.post('/api/auto-manager/automations', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const body = (req.body || {}) as Record<string, unknown>;
    const platform = String(body.platform || '') as SocialManagerPlatform;
    if (!VALID_PLATFORMS.includes(platform)) {
      res.status(400).json({ error: 'Invalid social manager platform.' });
      return;
    }
    const channelRaw = (body.channel || {}) as Record<string, unknown>;
    const result = upsertSocialAutomation(auth.uid, {
      ...(body as Record<string, unknown>),
      platform,
      channel: {
        channelId: String(channelRaw.channelId || `ch_${Date.now()}`),
        platform,
        linkedAccountId: channelRaw.linkedAccountId ? String(channelRaw.linkedAccountId) : undefined,
        externalId: channelRaw.externalId ? String(channelRaw.externalId) : undefined,
        name: String(channelRaw.name || 'My Channel'),
        handle: String(channelRaw.handle || '@channel'),
        logoUrl: channelRaw.logoUrl ? String(channelRaw.logoUrl) : undefined,
        bio: channelRaw.bio ? String(channelRaw.bio) : undefined,
        isRealVerified: Boolean(channelRaw.isRealVerified),
        updatedAt: new Date().toISOString(),
      },
    });
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ ok: true, config: result.config });
  });

  // Delete Social Automation
  app.delete('/api/auto-manager/automations/:id', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const ok = deleteSocialAutomation(auth.uid, String(req.params.id || ''));
    if (!ok) {
      res.status(404).json({ error: 'Automation not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // Trigger Immediate Autonomous Cycle (Trend Scan -> Gemini Content -> Safety Check -> Publish/Queue)
  app.post('/api/auto-manager/automations/:id/run-now', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const forwardedHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
    const rawHost = forwardedHost || String(req.get('host') || '').trim();
    const appOrigin =
      rawHost && !/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(rawHost)
        ? `${String(req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim()}://${rawHost}`
        : getFrontendUrl();
    const out = await runSocialAutomationCycle(
      auth.uid,
      String(req.params.id || ''),
      { createInteraction: deps.createInteraction },
      appOrigin,
    );
    if (!out.ok) {
      res.status(400).json({ error: out.error });
      return;
    }
    const state = loadUserAutoManagerState(auth.uid);
    res.json({ ok: true, item: out.item, state: sanitizeStateForClient(state) });
  });

  // Self-Healing SEO Rewrite for Underperforming Content
  app.post('/api/auto-manager/content/:contentId/heal', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const out = await selfHealContentMetadata(
        auth.uid,
        String(req.params.contentId || ''),
        { createInteraction: deps.createInteraction },
      );
      if (!out.ok) {
        res.status(404).json({ error: out.error });
        return;
      }
      res.json({ ok: true, item: out.item });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'SEO rewrite failed.' });
    }
  });

  // Automated Comment Reply (YouTube / Instagram / Facebook / Telegram Chat)
  app.post('/api/auto-manager/automations/:id/comment-reply', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const commentText = String(req.body?.commentText || '').trim();
    const author = String(req.body?.author || 'Viewer').trim();
    if (!commentText) {
      res.status(400).json({ error: 'Enter a comment or chat message to reply to.' });
      return;
    }
    try {
      const out = await generateSmartCommentReply(
        auth.uid,
        String(req.params.id || ''),
        commentText,
        author,
        { createInteraction: deps.createInteraction },
      );
      if (!out.ok) {
        res.status(400).json({ error: out.error });
        return;
      }
      res.json({ ok: true, reply: out.reply });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Reply generation failed.' });
    }
  });

  // --- Game Maker Auto Manager Routes ---
  app.post('/api/auto-manager/game-services/verify', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const service = String(req.body?.service || '') as GameServiceKey;
    if (!VALID_SERVICES.includes(service)) {
      res.status(400).json({ error: 'Invalid service key.' });
      return;
    }
    const out = await verifyAndSaveGameService(auth.uid, {
      service,
      endpointUrl: String(req.body?.endpointUrl || ''),
      username: String(req.body?.username || ''),
      apiKey: String(req.body?.apiKey || ''),
      password: String(req.body?.password || ''),
    });
    res.status(out.ok ? 200 : 400).json(out);
  });

  app.put('/api/auto-manager/game-config', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const state = loadUserAutoManagerState(auth.uid);
    const body = (req.body || {}) as Record<string, unknown>;
    const minG = Math.max(1, Math.min(20, Number(body.minGamesPerDay ?? state.gameConfig.minGamesPerDay)));
    const maxG = Math.max(minG, Math.min(30, Number(body.maxGamesPerDay ?? state.gameConfig.maxGamesPerDay)));
    state.gameConfig = {
      ...state.gameConfig,
      active: typeof body.active === 'boolean' ? body.active : state.gameConfig.active,
      minGamesPerDay: minG,
      maxGamesPerDay: maxG,
      categories: Array.isArray(body.categories)
        ? body.categories.map((c) => String(c).slice(0, 40)).slice(0, 12)
        : state.gameConfig.categories,
      reUpdateMode: typeof body.reUpdateMode === 'boolean' ? body.reUpdateMode : state.gameConfig.reUpdateMode,
      language: typeof body.language === 'string' && body.language.trim() ? body.language.trim().slice(0, 48) : state.gameConfig.language,
      updatedAt: new Date().toISOString(),
    };
    saveUserAutoManagerState(auth.uid, state);
    res.json({ ok: true, gameConfig: state.gameConfig });
  });

  app.post('/api/auto-manager/game-pipeline/run', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const out = await runGameMakerPipelineCycle(auth.uid, { createInteraction: deps.createInteraction });
      if (!out.ok) {
        res.status(400).json({ error: out.error });
        return;
      }
      const state = loadUserAutoManagerState(auth.uid);
      res.json({
        ok: true,
        game: out.game,
        action: out.action,
        state: sanitizeStateForClient(state),
      });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Game pipeline cycle failed.' });
    }
  });
}
