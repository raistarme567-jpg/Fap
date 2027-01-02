import crypto from 'node:crypto';
import fs from 'node:fs';
import express from 'express';
import type { GoogleGenAI } from '@google/genai';
import { getBackendUrl } from '../config/appUrl';
import {
  ALLOWED_TTS_VOICES,
  createSignedMediaToken,
  deleteUserSlot,
  deleteUserVideoAsync,
  extractJsonFromText,
  getUserVideoAssetPath,
  getUserVideoRecord,
  listUserVideos,
  markVideoPosted,
  normalizeCharacter,
  pickVoiceForCharacter,
  readUserSlots,
  sanitizeAction,
  sanitizeCameraAngle,
  sanitizeEnv,
  sanitizeExpression,
  sanitizeMood,
  saveUserSlot,
  synthesizeTtsWav,
  transcodeFileToMp4AndSave,
  verifySignedMediaToken,
  type CharacterDuoSlot,
  type CharacterEnvironment,
  type CharacterIdeaCard,
  type Saved3DShortRecord,
  type ShortIdeaCard,
  type ShortScene3D,
  type ShortScriptBundle,
  type TtsVoiceName,
} from './shorts3dEngine';
import {
  createTempMediaPath,
  mediaRenderQueue,
  safeUnlink,
  streamRequestBodyToFile,
} from './backgroundJobQueue';
import { publishLiveToPlatform } from './platformVerifier';

interface Shorts3dDeps {
  verifyUser: (req: express.Request) => Promise<{ ok: boolean; uid?: string; email?: string; error?: string }>;
  createInteraction: (
    userId: string | null | undefined,
    params: Record<string, unknown> & { model?: string },
  ) => Promise<{ output_text?: string; usedUserKey: boolean; maskedHint: string | null; rotatedFromRateLimit: boolean }>;
  getAudioClient: (userId?: string | null) => GoogleGenAI | null;
}

function writeSseEvent(res: express.Response, event: string, data: Record<string, unknown>) {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function attachSignedUrls(uid: string, record: Saved3DShortRecord) {
  const fileToken = createSignedMediaToken(uid, record.id, 'file');
  const thumbToken = createSignedMediaToken(uid, record.id, 'thumb');
  return {
    ...record,
    videoUrl: `/api/3d-shorts/videos/${encodeURIComponent(record.id)}/file?uid=${encodeURIComponent(uid)}&t=${encodeURIComponent(fileToken)}`,
    downloadUrl: `/api/3d-shorts/videos/${encodeURIComponent(record.id)}/file?uid=${encodeURIComponent(uid)}&t=${encodeURIComponent(fileToken)}&download=1`,
    thumbUrl: record.thumbFileName
      ? `/api/3d-shorts/videos/${encodeURIComponent(record.id)}/thumb?uid=${encodeURIComponent(uid)}&t=${encodeURIComponent(thumbToken)}`
      : undefined,
  };
}

function computeEnvironmentLabel(env: CharacterEnvironment): string {
  const map: Record<CharacterEnvironment, string> = {
    chai_stall: 'Desi Chai Stall',
    living_room: 'Warm Living Room',
    office: 'Modern Office Studio',
    haunted_haveli: 'Haunted Haveli',
    village_courtyard: 'Village Courtyard',
    school_classroom: 'School Classroom',
    street_market: 'Bustling Street Market',
    cricket_ground: 'Local Cricket Ground',
  };
  return map[env] || 'Animated Stage';
}

export function registerShorts3dRoutes(app: express.Express, deps: Shorts3dDeps) {
  const requireAuth = async (req: express.Request, res: express.Response): Promise<{ uid: string; email?: string } | null> => {
    const check = await deps.verifyUser(req).catch(() => ({ ok: false, uid: undefined, email: undefined }));
    if (!check.ok || !check.uid) {
      res.status(401).json({ error: 'Please sign in to access your 3D Shorts studio.' });
      return null;
    }
    return { uid: check.uid, email: check.email };
  };

  // --- 1. Duo Character Slots (Slots 1, 2, 3) ---
  app.get('/api/3d-shorts/slots', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      res.json({ ok: true, slots: readUserSlots(auth.uid) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Could not load character slots.' });
    }
  });

  app.put('/api/3d-shorts/slots/:slotIndex', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const idx = Number(req.params.slotIndex);
    if (idx !== 1 && idx !== 2 && idx !== 3) {
      res.status(400).json({ error: 'Slot index must be 1, 2, or 3.' });
      return;
    }
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const rawChars = Array.isArray(body.characters) ? body.characters : [];
      if (rawChars.length !== 2) {
        res.status(400).json({ error: 'Each slot requires exactly 2 characters.' });
        return;
      }
      const c1 = normalizeCharacter((rawChars[0] || {}) as Record<string, unknown>, 0);
      const c2 = normalizeCharacter((rawChars[1] || {}) as Record<string, unknown>, 1);
      const env = sanitizeEnv(body.environment);
      const slot: CharacterDuoSlot = {
        slotIndex: idx as 1 | 2 | 3,
        duoName: String(body.duoName || `${c1.name} & ${c2.name}`).trim().slice(0, 64),
        language: String(body.language || 'Hindi').trim().slice(0, 40),
        styleCategory: String(body.styleCategory || 'Desi Jokes').trim().slice(0, 60),
        environment: env,
        environmentLabel: String(body.environmentLabel || computeEnvironmentLabel(env)).trim().slice(0, 60),
        environmentMood: sanitizeMood(body.environmentMood),
        characters: [c1, c2],
        createdAt: typeof body.createdAt === 'string' ? body.createdAt : new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      const saved = saveUserSlot(auth.uid, idx as 1 | 2 | 3, slot);
      res.json({ ok: true, slot: saved });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed saving character slot.' });
    }
  });

  app.delete('/api/3d-shorts/slots/:slotIndex', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const idx = Number(req.params.slotIndex);
    if (idx !== 1 && idx !== 2 && idx !== 3) {
      res.status(400).json({ error: 'Slot index must be 1, 2, or 3.' });
      return;
    }
    try {
      deleteUserSlot(auth.uid, idx as 1 | 2 | 3);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed clearing slot.' });
    }
  });

  // --- 2. Generate 5 Character Duo Ideas (Gemini API) ---
  app.post('/api/3d-shorts/character-ideas', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const language = String(req.body?.language || 'Hindi').trim().slice(0, 40);
      const styleCategory = String(req.body?.styleCategory || 'Desi Jokes').trim().slice(0, 80);
      const customPrompt = String(req.body?.customPrompt || '').trim().slice(0, 500);
      const excludeNames = Array.isArray(req.body?.excludeNames)
        ? req.body.excludeNames.map((n: unknown) => String(n).slice(0, 40)).slice(0, 20)
        : [];

      const prompt = [
        `You are a creative director for viral 3D animated vertical YouTube Shorts & Instagram Reels.`,
        `Generate EXACTLY 5 distinct, fresh, hilarious/memorable 2-character duo concepts.`,
        `Language: ${language}.`,
        `Story Style / Category: ${styleCategory}.`,
        customPrompt ? `User Custom Concept: ${customPrompt}` : '',
        excludeNames.length > 0 ? `DO NOT repeat any of these previous duo names or character names: ${excludeNames.join(', ')}.` : '',
        `Choose environment strictly from: chai_stall, living_room, office, haunted_haveli, village_courtyard, school_classroom, street_market, cricket_ground.`,
        `Return ONLY a valid JSON array of 5 objects with keys:`,
        `duoName, tagline, environment, environmentLabel, char1, char2.`,
        `Each of char1 and char2 must have: name, role, personality, visualLook, gender ("male"|"female"|"neutral"), ageGroup ("kid"|"young"|"adult"|"elder").`,
        `Write catchy, culturally authentic character names suitable for ${language} audiences.`,
      ]
        .filter(Boolean)
        .join('\n');

      const result = await deps.createInteraction(auth.uid, {
        input: prompt,
        system_instruction: 'Return strictly valid JSON array of 5 duo ideas. No markdown fences or prose.',
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                duoName: { type: 'string' },
                tagline: { type: 'string' },
                environment: { type: 'string' },
                environmentLabel: { type: 'string' },
                char1: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    role: { type: 'string' },
                    personality: { type: 'string' },
                    visualLook: { type: 'string' },
                    gender: { type: 'string' },
                    ageGroup: { type: 'string' },
                  },
                  required: ['name', 'role', 'personality', 'visualLook', 'gender', 'ageGroup'],
                },
                char2: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    role: { type: 'string' },
                    personality: { type: 'string' },
                    visualLook: { type: 'string' },
                    gender: { type: 'string' },
                    ageGroup: { type: 'string' },
                  },
                  required: ['name', 'role', 'personality', 'visualLook', 'gender', 'ageGroup'],
                },
              },
              required: ['duoName', 'tagline', 'environment', 'char1', 'char2'],
            },
          },
        },
        store: false,
      });

      const parsed = extractJsonFromText(result.output_text || '[]');
      const arr = Array.isArray(parsed) ? parsed : [];
      if (arr.length === 0) {
        res.status(502).json({ error: 'Gemini returned no character ideas. Please try again.' });
        return;
      }

      const ideas: CharacterIdeaCard[] = arr.slice(0, 5).map((item, i) => {
        const obj = (item || {}) as Record<string, unknown>;
        const c1 = (obj.char1 || {}) as Record<string, unknown>;
        const c2 = (obj.char2 || {}) as Record<string, unknown>;
        const env = sanitizeEnv(obj.environment);
        return {
          id: `idea_${Date.now()}_${i}_${crypto.randomBytes(2).toString('hex')}`,
          duoName: String(obj.duoName || `${c1.name || 'Lead'} & ${c2.name || 'Sidekick'}`).slice(0, 64),
          tagline: String(obj.tagline || 'Memorable comedy duo').slice(0, 140),
          environment: env,
          environmentLabel: String(obj.environmentLabel || computeEnvironmentLabel(env)).slice(0, 60),
          char1: {
            name: String(c1.name || 'Kaka').slice(0, 32),
            role: String(c1.role || 'Lead').slice(0, 40),
            personality: String(c1.personality || 'Witty and bold').slice(0, 140),
            visualLook: String(c1.visualLook || 'Colorful traditional outfit').slice(0, 180),
            gender: c1.gender === 'female' ? 'female' : c1.gender === 'neutral' ? 'neutral' : 'male',
            ageGroup:
              c1.ageGroup === 'kid' || c1.ageGroup === 'young' || c1.ageGroup === 'elder' ? c1.ageGroup : 'adult',
          },
          char2: {
            name: String(c2.name || 'Bunty').slice(0, 32),
            role: String(c2.role || 'Sidekick').slice(0, 40),
            personality: String(c2.personality || 'Clever and energetic').slice(0, 140),
            visualLook: String(c2.visualLook || 'Bright modern casual outfit').slice(0, 180),
            gender: c2.gender === 'female' ? 'female' : c2.gender === 'neutral' ? 'neutral' : 'male',
            ageGroup:
              c2.ageGroup === 'kid' || c2.ageGroup === 'young' || c2.ageGroup === 'elder' ? c2.ageGroup : 'young',
          },
        };
      });

      res.json({ ok: true, ideas });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Failed generating character ideas.' });
    }
  });

  // --- 3. 5-Step 3D Character Creation Pipeline (SSE Streaming + Cancel Support) ---
  app.post('/api/3d-shorts/character-build', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    let aborted = false;
    req.on('close', () => {
      aborted = true;
    });

    try {
      const idea = (req.body?.idea || {}) as Record<string, unknown>;
      const language = String(req.body?.language || 'Hindi').trim().slice(0, 40);
      const styleCategory = String(req.body?.styleCategory || 'Desi Jokes').trim().slice(0, 80);
      const slotIndexRaw = Number(req.body?.slotIndex);
      const slotIndex: 1 | 2 | 3 = slotIndexRaw === 2 ? 2 : slotIndexRaw === 3 ? 3 : 1;

      // STEP 1 (0–20%): Designing your cast (Gemini API structured schema)
      writeSseEvent(res, 'progress', { step: 1, percent: 8, label: 'Designing your cast...' });
      if (aborted) return res.end();

      const schemaPrompt = [
        `Design a complete stylized 3D animated character duo for a vertical short video studio.`,
        `Language: ${language}. Style: ${styleCategory}.`,
        `Idea Seed: ${JSON.stringify(idea).slice(0, 1200)}`,
        `Return ONLY a JSON object with keys: duoName, environment, environmentLabel, environmentMood, characters (array of 2).`,
        `environment must be one of: chai_stall, living_room, office, haunted_haveli, village_courtyard, school_classroom, street_market, cricket_ground.`,
        `environmentMood must be one of: warm_day, sunset, bright_indoor, spooky_night, festive.`,
        `Each character object MUST have:`,
        `name, role, gender ("male"|"female"|"neutral"), ageGroup ("kid"|"young"|"adult"|"elder"), personality,`,
        `skinColor (#RRGGBB realistic warm/rich human skin tone),`,
        `hairStyle (short|spiky|curly|bun|long|bald|sidepart|ponytail|uncle_balding|dupatta),`,
        `hairColor (#RRGGBB), outfitType (kurta|shirt|tshirt|saree|hoodie|blazer|vest|sherwani|apron|tracksuit),`,
        `outfitPrimary (#RRGGBB vibrant contrasting color), outfitSecondary (#RRGGBB), shoeColor (#RRGGBB), eyeColor (#RRGGBB),`,
        `accessory (none|glasses|sunglasses|turban|cap|bindi|headphones|tie|scarf|gamcha),`,
        `facialHair (none|mustache|beard|stubble|goatee), bodyBuild (slim|average|stout|tall|kid),`,
        `defaultExpression (happy|funny|angry|shocked|sad|thinking|smug),`,
        `voiceId (Puck|Charon|Kore|Fenrir|Zephyr — ensure the 2 characters have DIFFERENT voices matching age/gender),`,
        `voiceStyle (short acting direction), sampleLine (fun 1-sentence greeting in ${language} saying hello!).`,
      ].join('\n');

      const aiResult = await deps.createInteraction(auth.uid, {
        input: schemaPrompt,
        system_instruction: 'Return strictly valid JSON only matching the requested 3D character duo schema.',
        response_format: { type: 'text', mime_type: 'application/json' },
        store: false,
      });

      if (aborted) return res.end();
      const rawObj = extractJsonFromText(aiResult.output_text || '{}') as Record<string, unknown>;
      writeSseEvent(res, 'progress', { step: 1, percent: 20, label: 'Cast designed! Sculpting body & face...' });

      // STEP 2 (20–45%): Sculpting body & face
      const rawChars = Array.isArray(rawObj.characters) ? rawObj.characters : [{}, {}];
      const char1 = normalizeCharacter((rawChars[0] || {}) as Record<string, unknown>, 0);
      const char2 = normalizeCharacter((rawChars[1] || {}) as Record<string, unknown>, 1);
      // Guarantee distinct voices
      if (char1.voiceId === char2.voiceId) {
        char1.voiceId = pickVoiceForCharacter(char1.gender, char1.ageGroup, 0);
        char2.voiceId = pickVoiceForCharacter(char2.gender, char2.ageGroup, 1);
        if (char1.voiceId === char2.voiceId) char2.voiceId = char1.voiceId === 'Puck' ? 'Charon' : 'Puck';
      }
      writeSseEvent(res, 'progress', {
        step: 2,
        percent: 42,
        label: `Sculpted facial morph targets & proportions for ${char1.name} & ${char2.name}`,
      });
      if (aborted) return res.end();

      // STEP 3 (45–70%): Clothing, hair & bones
      const env = sanitizeEnv(rawObj.environment || idea.environment);
      const duo: CharacterDuoSlot = {
        slotIndex,
        duoName: String(rawObj.duoName || `${char1.name} & ${char2.name}`).slice(0, 64),
        language,
        styleCategory,
        environment: env,
        environmentLabel: String(rawObj.environmentLabel || computeEnvironmentLabel(env)).slice(0, 60),
        environmentMood: sanitizeMood(rawObj.environmentMood),
        characters: [char1, char2],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      writeSseEvent(res, 'progress', {
        step: 3,
        percent: 68,
        label: 'Applied 3D outfits, hairstyles, accessories & skeletal rig',
      });
      if (aborted) return res.end();

      // STEP 4 (70–90%): Giving each a voice in parallel (real Gemini TTS synthesis)
      writeSseEvent(res, 'progress', {
        step: 4,
        percent: 76,
        label: `Synthesizing AI voices for ${char1.name} & ${char2.name}...`,
      });
      const audioClient = deps.getAudioClient(auth.uid);
      const [v1, v2] = await Promise.all([
        synthesizeTtsWav(audioClient, {
          text: char1.sampleLine,
          voice: char1.voiceId,
          language,
          style: char1.voiceStyle,
        }),
        synthesizeTtsWav(audioClient, {
          text: char2.sampleLine,
          voice: char2.voiceId,
          language,
          style: char2.voiceStyle,
        }),
      ]);
      if (aborted) return res.end();
      if (v1.audioBase64) duo.characters[0].sampleAudioBase64 = v1.audioBase64;
      if (v2.audioBase64) duo.characters[1].sampleAudioBase64 = v2.audioBase64;

      const voiceWarnings = [v1.error, v2.error].filter(Boolean);
      writeSseEvent(res, 'progress', {
        step: 4,
        percent: 90,
        label: voiceWarnings.length > 0 ? 'Voices assigned (preview audio note attached)' : 'Distinct AI voices ready!',
      });

      // STEP 5 (90–100%): Saying hello
      writeSseEvent(res, 'progress', { step: 5, percent: 97, label: 'Setting up 3D stage & saying hello...' });
      writeSseEvent(res, 'complete', {
        step: 5,
        percent: 100,
        label: 'Ready! Tap Play Voice or edit with the pencil tool.',
        duo,
        voiceWarning: voiceWarnings.length > 0 ? voiceWarnings.join(' | ') : undefined,
      });
      res.end();
    } catch (err) {
      if (!aborted) {
        writeSseEvent(res, 'error', {
          error: err instanceof Error ? err.message : 'Character build pipeline failed.',
        });
      }
      res.end();
    }
  });

  // --- 4. Targeted Pencil Edit (Updates ONLY requested attributes) ---
  app.post('/api/3d-shorts/character-edit', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const duo = req.body?.duo as CharacterDuoSlot | undefined;
      const instruction = String(req.body?.instruction || '').trim().slice(0, 500);
      if (!duo || !Array.isArray(duo.characters) || duo.characters.length !== 2) {
        res.status(400).json({ error: 'Valid character duo required.' });
        return;
      }
      if (!instruction) {
        res.status(400).json({ error: 'Describe what you want to change.' });
        return;
      }

      // Strip bulky base64 audio before sending to Gemini
      const lightDuo = {
        duoName: duo.duoName,
        environment: duo.environment,
        environmentMood: duo.environmentMood,
        characters: duo.characters.map(({ sampleAudioBase64: _a, ...rest }) => rest),
      };

      const prompt = [
        `You are updating a 3D animated character duo using a TARGETED edit.`,
        `Current duo JSON: ${JSON.stringify(lightDuo)}`,
        `User Edit Request: "${instruction}"`,
        `RULES: Change ONLY the specific attributes requested (e.g., outfitPrimary color, hairStyle, accessory, facialHair, skinColor, expression, environment, or name).`,
        `Keep ALL OTHER fields, character identities, and voices EXACTLY identical.`,
        `Return ONLY the full updated JSON object (duoName, environment, environmentMood, characters[2]).`,
      ].join('\n');

      const result = await deps.createInteraction(auth.uid, {
        input: prompt,
        system_instruction: 'Return strictly valid JSON preserving untouched attributes exactly.',
        response_format: { type: 'text', mime_type: 'application/json' },
        store: false,
      });

      const updatedRaw = extractJsonFromText(result.output_text || '{}') as Record<string, unknown>;
      const rawChars = Array.isArray(updatedRaw.characters) ? updatedRaw.characters : duo.characters;

      const updatedDuo: CharacterDuoSlot = {
        ...duo,
        duoName: typeof updatedRaw.duoName === 'string' && updatedRaw.duoName.trim() ? updatedRaw.duoName.trim().slice(0, 64) : duo.duoName,
        environment: updatedRaw.environment ? sanitizeEnv(updatedRaw.environment) : duo.environment,
        environmentLabel: computeEnvironmentLabel(updatedRaw.environment ? sanitizeEnv(updatedRaw.environment) : duo.environment),
        environmentMood: updatedRaw.environmentMood ? sanitizeMood(updatedRaw.environmentMood) : duo.environmentMood,
        characters: [
          {
            ...normalizeCharacter({ ...duo.characters[0], ...((rawChars[0] || {}) as Record<string, unknown>) }, 0),
            sampleAudioBase64: duo.characters[0].sampleAudioBase64,
          },
          {
            ...normalizeCharacter({ ...duo.characters[1], ...((rawChars[1] || {}) as Record<string, unknown>) }, 1),
            sampleAudioBase64: duo.characters[1].sampleAudioBase64,
          },
        ],
        updatedAt: new Date().toISOString(),
      };

      res.json({ ok: true, duo: updatedDuo });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Failed applying targeted edit.' });
    }
  });

  // --- 5. Single Character Voice Audition / Voice Swap ---
  app.post('/api/3d-shorts/voice-preview', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const text = String(req.body?.text || 'Hello! Let us make a super fun 3D short together!').trim().slice(0, 300);
      const voiceRaw = String(req.body?.voiceId || 'Puck');
      const voiceId: TtsVoiceName = (ALLOWED_TTS_VOICES as readonly string[]).includes(voiceRaw)
        ? (voiceRaw as TtsVoiceName)
        : 'Puck';
      const language = String(req.body?.language || 'English').trim().slice(0, 40);
      const style = String(req.body?.voiceStyle || 'cheerful expressive cartoon voice').trim().slice(0, 140);

      const audioClient = deps.getAudioClient(auth.uid);
      const synth = await synthesizeTtsWav(audioClient, { text, voice: voiceId, language, style });
      if (!synth.audioBase64) {
        res.status(502).json({ error: synth.error || 'Voice synthesis failed.' });
        return;
      }
      res.json({
        ok: true,
        audioBase64: synth.audioBase64,
        mimeType: 'audio/wav',
        durationSec: synth.durationSec,
        voiceId,
      });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Voice preview failed.' });
    }
  });

  // --- 6. Give Me 5 Short Story Ideas ---
  app.post('/api/3d-shorts/short-ideas', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const duo = req.body?.duo as CharacterDuoSlot | undefined;
      const category = String(req.body?.category || 'Desi Joke').trim().slice(0, 80);
      const language = String(req.body?.language || duo?.language || 'Hindi').trim().slice(0, 40);
      const durationSec = Number(req.body?.durationSec) || 30;
      const c1Name = duo?.characters?.[0]?.name || 'Character 1';
      const c2Name = duo?.characters?.[1]?.name || 'Character 2';

      const prompt = [
        `Generate EXACTLY 5 viral, hilarious/engaging ${durationSec}-second vertical 3D Short story concepts.`,
        `Cast: ${c1Name} (${duo?.characters?.[0]?.personality || 'lead'}) and ${c2Name} (${duo?.characters?.[1]?.personality || 'sidekick'}).`,
        `Language: ${language}. Category: ${category}.`,
        `Environment options: chai_stall, living_room, office, haunted_haveli, village_courtyard, school_classroom, street_market, cricket_ground.`,
        `Return ONLY a valid JSON array of 5 objects with keys: title, category, hook, summary, punchline, dialoguePreview, environment.`,
      ].join('\n');

      const result = await deps.createInteraction(auth.uid, {
        input: prompt,
        system_instruction: 'Return strictly valid JSON array of 5 short story concepts.',
        response_format: { type: 'text', mime_type: 'application/json' },
        store: false,
      });

      const parsed = extractJsonFromText(result.output_text || '[]');
      const arr = Array.isArray(parsed) ? parsed : [];
      const ideas: ShortIdeaCard[] = arr.slice(0, 5).map((item, i) => {
        const obj = (item || {}) as Record<string, unknown>;
        return {
          id: `short_idea_${Date.now()}_${i}`,
          title: String(obj.title || `Funny Short #${i + 1}`).slice(0, 90),
          category: String(obj.category || category).slice(0, 40),
          hook: String(obj.hook || '').slice(0, 160),
          summary: String(obj.summary || '').slice(0, 260),
          punchline: String(obj.punchline || '').slice(0, 160),
          dialoguePreview: String(obj.dialoguePreview || '').slice(0, 320),
          environment: sanitizeEnv(obj.environment || duo?.environment),
        };
      });
      res.json({ ok: true, ideas });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Failed generating short story ideas.' });
    }
  });

  // --- 7. 5-Step Short Production Pipeline (SSE Streaming) ---
  app.post('/api/3d-shorts/short-build', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    let aborted = false;
    req.on('close', () => {
      aborted = true;
    });

    try {
      const duo = req.body?.duo as CharacterDuoSlot | undefined;
      if (!duo || !Array.isArray(duo.characters) || duo.characters.length !== 2) {
        writeSseEvent(res, 'error', { error: 'Select a saved 2-character duo slot first.' });
        return res.end();
      }
      const c1 = duo.characters[0];
      const c2 = duo.characters[1];
      const targetDurationSec = Math.max(15, Math.min(60, Number(req.body?.durationSec) || 30));
      const sceneCount = targetDurationSec <= 20 ? 3 : targetDurationSec <= 35 ? 4 : targetDurationSec <= 45 ? 5 : 6;
      const language = String(req.body?.language || duo.language || 'Hindi').trim().slice(0, 40);
      const category = String(req.body?.category || duo.styleCategory || 'Desi Joke').trim().slice(0, 80);
      const customScript = String(req.body?.customScript || '').trim().slice(0, 2500);
      const idea = (req.body?.idea || null) as ShortIdeaCard | null;

      // STEP 1: Writing & directing the story
      writeSseEvent(res, 'progress', { step: 1, percent: 10, label: 'Writing & directing the story...' });
      const scriptPrompt = [
        `Direct a punchy ${targetDurationSec}-second 3D animated vertical short (9:16) with EXACTLY ${sceneCount} scenes.`,
        `Characters: Character 1 = "${c1.name}" (${c1.role}, ${c1.personality}). Character 2 = "${c2.name}" (${c2.role}, ${c2.personality}).`,
        `Language for ALL dialogue & captions: ${language}. Category: ${category}.`,
        `Default Environment: ${idea?.environment || duo.environment}.`,
        customScript
          ? `Adapt and direct the user's EXACT script into ${sceneCount} dynamic 3D scenes:\n"""${customScript}"""`
          : idea
            ? `Build the full short from this selected concept:\nTitle: ${idea.title}\nHook: ${idea.hook}\nSummary: ${idea.summary}\nPunchline: ${idea.punchline}`
            : `Invent a viral, laugh-out-loud story with a strong hook and funny twist ending.`,
        `Keep each dialogue line short and snappy (6 to 16 words) so total video fits ~${targetDurationSec}s naturally.`,
        `Return ONLY a valid JSON object with keys:`,
        `title, socialTitle, socialCaption, hashtags (array of 6 strings starting with #), scenes (array of ${sceneCount} objects).`,
        `Each scene object MUST have:`,
        `title, setting, environment (chai_stall|living_room|office|haunted_haveli|village_courtyard|school_classroom|street_market|cricket_ground),`,
        `environmentMood (warm_day|sunset|bright_indoor|spooky_night|festive),`,
        `cameraAngle (wide|char1_closeup|char2_closeup|over_shoulder_1|over_shoulder_2|dramatic_push|dutch_comedy),`,
        `lineChar1, lineChar2,`,
        `emotionChar1 (happy|funny|angry|shocked|sad|thinking|smug), emotionChar2,`,
        `actionChar1 (idle|talk|wave|laugh|jump_shock|point|angry_shake|facepalm|think|celebrate), actionChar2.`,
      ].join('\n');

      const aiRes = await deps.createInteraction(auth.uid, {
        input: scriptPrompt,
        system_instruction: 'Return strictly valid JSON only representing the directed 3D short script.',
        response_format: { type: 'text', mime_type: 'application/json' },
        store: false,
      });
      if (aborted) return res.end();

      const raw = extractJsonFromText(aiRes.output_text || '{}') as Record<string, unknown>;
      const rawScenes = Array.isArray(raw.scenes) ? raw.scenes : [];
      if (rawScenes.length === 0) {
        writeSseEvent(res, 'error', { error: 'Gemini returned an empty scene script. Please try again.' });
        return res.end();
      }

      writeSseEvent(res, 'progress', {
        step: 1,
        percent: 25,
        label: `Directed ${rawScenes.length} scenes! Recording character voices...`,
      });

      // STEP 2: Recording all scene voices in parallel (bounded concurrency = 4 for <1 min builds)
      const audioClient = deps.getAudioClient(auth.uid);
      let voiceWarningCount = 0;
      let completedScenes = 0;

      const sceneJobs = rawScenes.map((rawScene, i) => async (): Promise<ShortScene3D> => {
        const sObj = (rawScene || {}) as Record<string, unknown>;
        const line1 = String(sObj.lineChar1 || '').trim().slice(0, 320);
        const line2 = String(sObj.lineChar2 || '').trim().slice(0, 320);
        const emotion1 = sanitizeExpression(sObj.emotionChar1);
        const emotion2 = sanitizeExpression(sObj.emotionChar2);

        const [a1, a2] = await Promise.all([
          line1
            ? synthesizeTtsWav(audioClient, {
                text: line1,
                voice: c1.voiceId,
                language,
                style: `${c1.voiceStyle}, feeling ${emotion1}`,
              })
            : Promise.resolve({ durationSec: 0, audioBase64: undefined, error: undefined }),
          line2
            ? synthesizeTtsWav(audioClient, {
                text: line2,
                voice: c2.voiceId,
                language,
                style: `${c2.voiceStyle}, feeling ${emotion2}`,
              })
            : Promise.resolve({ durationSec: 0, audioBase64: undefined, error: undefined }),
        ]);

        if (a1.error) voiceWarningCount++;
        if (a2.error) voiceWarningCount++;
        completedScenes++;

        if (!aborted) {
          const pct = 28 + Math.round((completedScenes / rawScenes.length) * 44);
          writeSseEvent(res, 'progress', {
            step: 2,
            percent: pct,
            label: `Recorded voiceover — ${completedScenes} of ${rawScenes.length} scenes ready`,
          });
        }

        return {
          index: i + 1,
          title: String(sObj.title || `Scene ${i + 1}`).slice(0, 64),
          setting: String(sObj.setting || computeEnvironmentLabel(sanitizeEnv(sObj.environment || duo.environment))).slice(0, 200),
          environment: sanitizeEnv(sObj.environment || duo.environment),
          environmentMood: sanitizeMood(sObj.environmentMood || duo.environmentMood),
          cameraAngle: sanitizeCameraAngle(sObj.cameraAngle),
          lineChar1: line1,
          lineChar2: line2,
          emotionChar1: emotion1,
          emotionChar2: emotion2,
          actionChar1: sanitizeAction(sObj.actionChar1),
          actionChar2: sanitizeAction(sObj.actionChar2),
          audioChar1Base64: a1.audioBase64,
          audioChar2Base64: a2.audioBase64,
          durationChar1Sec: a1.durationSec,
          durationChar2Sec: a2.durationSec,
          totalSceneSec: 0,
          startSec: 0,
          endSec: 0,
        };
      });

      const scenes: ShortScene3D[] = new Array(sceneJobs.length);
      const maxWorkers = Math.min(3, sceneJobs.length); // 3 scenes * 2 lines = up to 6 concurrent TTS requests
      let nextIdx = 0;
      await Promise.all(
        Array.from({ length: maxWorkers }, async () => {
          while (nextIdx < sceneJobs.length && !aborted) {
            const cur = nextIdx++;
            scenes[cur] = await sceneJobs[cur]();
          }
        }),
      );
      if (aborted) return res.end();

      // STEP 3: Building the place & the cast
      writeSseEvent(res, 'progress', {
        step: 3,
        percent: 78,
        label: 'Building 3D stage environment & placing rigged cast...',
      });

      // STEP 4: Checking every line & syncing exact speech timings
      let cursor = 0;
      for (const sc of scenes) {
        const pad = 0.35;
        const gap = sc.lineChar1 && sc.lineChar2 ? 0.25 : 0;
        const dur = Number((sc.durationChar1Sec + gap + sc.durationChar2Sec + pad).toFixed(2));
        sc.startSec = Number(cursor.toFixed(2));
        sc.totalSceneSec = Math.max(2.2, dur);
        cursor += sc.totalSceneSec;
        sc.endSec = Number(cursor.toFixed(2));
      }

      writeSseEvent(res, 'progress', {
        step: 4,
        percent: 90,
        label: `Synchronized lip-sync, gestures & camera cuts (${cursor.toFixed(1)}s)...`,
      });

      const hashtagsRaw = Array.isArray(raw.hashtags) ? raw.hashtags : [];
      const hashtags = hashtagsRaw
        .map((h) => String(h).trim())
        .filter(Boolean)
        .map((h) => (h.startsWith('#') ? h : `#${h}`))
        .slice(0, 12);

      const bundle: ShortScriptBundle = {
        id: `sbundle_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        title: String(raw.title || idea?.title || `${c1.name} & ${c2.name} Short`).slice(0, 100),
        socialTitle: String(raw.socialTitle || raw.title || `${c1.name} & ${c2.name} #shorts`).slice(0, 100),
        socialCaption: String(raw.socialCaption || `Watch ${c1.name} and ${c2.name} in this hilarious 3D animated short!`).slice(0, 1200),
        hashtags: hashtags.length > 0 ? hashtags : ['#3DShorts', '#Animation', '#Comedy', '#ViralShorts'],
        targetDurationSec,
        actualDurationSec: Number(cursor.toFixed(2)),
        language,
        category,
        scenes,
      };

      // STEP 5: Ready to watch
      writeSseEvent(res, 'complete', {
        step: 5,
        percent: 100,
        label: 'Ready to watch!',
        script: bundle,
        voiceWarning:
          voiceWarningCount > 0
            ? `${voiceWarningCount} voice line(s) used fallback timing because Gemini TTS quota/key returned an error.`
            : undefined,
      });
      res.end();
    } catch (err) {
      if (!aborted) {
        writeSseEvent(res, 'error', {
          error: err instanceof Error ? err.message : 'Short production pipeline failed.',
        });
      }
      res.end();
    }
  });

  // --- 8. Targeted "Fix It" Scene Editor ---
  app.post('/api/3d-shorts/scene-fix', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const duo = req.body?.duo as CharacterDuoSlot | undefined;
      const script = req.body?.script as ShortScriptBundle | undefined;
      const instruction = String(req.body?.instruction || '').trim().slice(0, 600);
      const explicitSceneIndex = Number(req.body?.sceneIndex) || 0;

      if (!duo || !script || !Array.isArray(script.scenes) || script.scenes.length === 0) {
        res.status(400).json({ error: 'Valid script and duo required.' });
        return;
      }
      if (!instruction) {
        res.status(400).json({ error: 'Write what you want to fix in the scene.' });
        return;
      }

      const c1 = duo.characters[0];
      const c2 = duo.characters[1];

      const lightScenes = script.scenes.map(
        ({ audioChar1Base64: _a1, audioChar2Base64: _a2, ...rest }) => rest,
      );

      const prompt = [
        `You are applying a TARGETED "Fix It" edit to a single scene in a 3D Short script.`,
        `Characters: Character 1 = "${c1.name}", Character 2 = "${c2.name}". Language: ${script.language}.`,
        `Current scenes JSON: ${JSON.stringify(lightScenes)}`,
        explicitSceneIndex > 0 ? `Target Scene Hint: Scene ${explicitSceneIndex}` : '',
        `User Fix Instruction: "${instruction}"`,
        `Choose which single sceneIndex (1-based) to update (matching the user's instruction).`,
        `Return ONLY a valid JSON object with keys:`,
        `sceneIndex (number), updatedScene (object with: title, setting, environment, environmentMood, cameraAngle, lineChar1, lineChar2, emotionChar1, emotionChar2, actionChar1, actionChar2), changeSummary (1 short sentence).`,
      ]
        .filter(Boolean)
        .join('\n');

      const aiRes = await deps.createInteraction(auth.uid, {
        input: prompt,
        system_instruction: 'Return strictly valid JSON only for the targeted scene fix.',
        response_format: { type: 'text', mime_type: 'application/json' },
        store: false,
      });

      const parsed = extractJsonFromText(aiRes.output_text || '{}') as Record<string, unknown>;
      const targetIdx = Math.max(
        1,
        Math.min(script.scenes.length, Number(parsed.sceneIndex) || explicitSceneIndex || 1),
      );
      const oldScene = script.scenes[targetIdx - 1];
      const u = (parsed.updatedScene || {}) as Record<string, unknown>;

      const nextLine1 = typeof u.lineChar1 === 'string' ? u.lineChar1.trim().slice(0, 320) : oldScene.lineChar1;
      const nextLine2 = typeof u.lineChar2 === 'string' ? u.lineChar2.trim().slice(0, 320) : oldScene.lineChar2;
      const nextEmo1 = u.emotionChar1 ? sanitizeExpression(u.emotionChar1) : oldScene.emotionChar1;
      const nextEmo2 = u.emotionChar2 ? sanitizeExpression(u.emotionChar2) : oldScene.emotionChar2;

      const audioClient = deps.getAudioClient(auth.uid);
      let audio1 = oldScene.audioChar1Base64;
      let dur1 = oldScene.durationChar1Sec;
      let audio2 = oldScene.audioChar2Base64;
      let dur2 = oldScene.durationChar2Sec;

      const need1 = nextLine1 !== oldScene.lineChar1 || nextEmo1 !== oldScene.emotionChar1 || !audio1;
      const need2 = nextLine2 !== oldScene.lineChar2 || nextEmo2 !== oldScene.emotionChar2 || !audio2;

      const [s1, s2] = await Promise.all([
        need1 && nextLine1
          ? synthesizeTtsWav(audioClient, {
              text: nextLine1,
              voice: c1.voiceId,
              language: script.language,
              style: `${c1.voiceStyle}, feeling ${nextEmo1}`,
            })
          : Promise.resolve(null),
        need2 && nextLine2
          ? synthesizeTtsWav(audioClient, {
              text: nextLine2,
              voice: c2.voiceId,
              language: script.language,
              style: `${c2.voiceStyle}, feeling ${nextEmo2}`,
            })
          : Promise.resolve(null),
      ]);

      if (need1) {
        audio1 = nextLine1 ? s1?.audioBase64 : undefined;
        dur1 = nextLine1 ? s1?.durationSec || 0 : 0;
      }
      if (need2) {
        audio2 = nextLine2 ? s2?.audioBase64 : undefined;
        dur2 = nextLine2 ? s2?.durationSec || 0 : 0;
      }

      const updatedScene: ShortScene3D = {
        ...oldScene,
        title: typeof u.title === 'string' && u.title.trim() ? u.title.trim().slice(0, 64) : oldScene.title,
        setting: typeof u.setting === 'string' && u.setting.trim() ? u.setting.trim().slice(0, 200) : oldScene.setting,
        environment: u.environment ? sanitizeEnv(u.environment) : oldScene.environment,
        environmentMood: u.environmentMood ? sanitizeMood(u.environmentMood) : oldScene.environmentMood,
        cameraAngle: u.cameraAngle ? sanitizeCameraAngle(u.cameraAngle) : oldScene.cameraAngle,
        lineChar1: nextLine1,
        lineChar2: nextLine2,
        emotionChar1: nextEmo1,
        emotionChar2: nextEmo2,
        actionChar1: u.actionChar1 ? sanitizeAction(u.actionChar1) : oldScene.actionChar1,
        actionChar2: u.actionChar2 ? sanitizeAction(u.actionChar2) : oldScene.actionChar2,
        audioChar1Base64: audio1,
        audioChar2Base64: audio2,
        durationChar1Sec: dur1,
        durationChar2Sec: dur2,
      };

      const nextScenes = script.scenes.map((sc, idx) => (idx === targetIdx - 1 ? updatedScene : sc));
      let cursor = 0;
      for (const sc of nextScenes) {
        const gap = sc.lineChar1 && sc.lineChar2 ? 0.25 : 0;
        sc.startSec = Number(cursor.toFixed(2));
        sc.totalSceneSec = Math.max(2.2, Number((sc.durationChar1Sec + gap + sc.durationChar2Sec + 0.35).toFixed(2)));
        cursor += sc.totalSceneSec;
        sc.endSec = Number(cursor.toFixed(2));
      }

      res.json({
        ok: true,
        sceneIndex: targetIdx,
        changeSummary: String(parsed.changeSummary || `Updated Scene ${targetIdx}.`).slice(0, 200),
        updatedScene,
        actualDurationSec: Number(cursor.toFixed(2)),
        timings: nextScenes.map((s) => ({
          index: s.index,
          startSec: s.startSec,
          endSec: s.endSec,
          totalSceneSec: s.totalSceneSec,
        })),
      });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Failed fixing scene.' });
    }
  });

  // --- 9. Streaming Disk Upload + Async Queued FFmpeg MP4 Encoder (HTTP 202) ---
  app.post('/api/3d-shorts/encode-mp4', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;

    const ct = String(req.headers['content-type'] || '').toLowerCase();
    const inputExt: 'webm' | 'mp4' = ct.includes('mp4') ? 'mp4' : 'webm';
    const maxBytes = 90 * 1024 * 1024;
    let inputPath = '';

    try {
      const metaHeader = String(req.headers['x-short-meta'] || '{}');
      let meta: Record<string, unknown> = {};
      try {
        meta = JSON.parse(decodeURIComponent(metaHeader)) as Record<string, unknown>;
      } catch {
        meta = {};
      }

      inputPath = await createTempMediaPath('upload_3d', inputExt);
      const { bytesWritten } = await streamRequestBodyToFile(req, inputPath, maxBytes);
      if (bytesWritten < 1024) {
        await safeUnlink(inputPath);
        res.status(400).json({ error: 'Recorded video stream is empty or too short.' });
        return;
      }

      const saveToGallery = meta.saveToGallery !== false;
      const job = mediaRenderQueue.enqueue<{
        ok: true;
        video?: ReturnType<typeof attachSignedUrls>;
        fileName?: string;
        sizeBytes?: number;
      }>({
        type: '3d-short-encode-mp4',
        ownerUid: auth.uid,
        initialStage: 'Queued for H.264/AAC MP4 encoding...',
        timeoutMs: 180_000,
        cleanup: () => safeUnlink(inputPath),
        task: async ({ updateProgress, signal }) => {
          const out = await transcodeFileToMp4AndSave({
            uid: auth.uid,
            inputPath,
            title: String(meta.title || '3D Short Video'),
            socialTitle: String(meta.socialTitle || meta.title || '3D Short Video'),
            socialCaption: String(meta.socialCaption || ''),
            hashtags: Array.isArray(meta.hashtags) ? meta.hashtags.map(String) : [],
            durationSec: Number(meta.durationSec) || 30,
            language: String(meta.language || 'English'),
            duoName: String(meta.duoName || '3D Duo'),
            thumbBase64: typeof meta.thumbBase64 === 'string' ? meta.thumbBase64 : undefined,
            saveToGallery,
            signal,
            onProgress: (pct, stage) => updateProgress(pct, stage),
          });

          if (out.record) {
            return {
              result: {
                ok: true,
                video: attachSignedUrls(auth.uid, out.record),
              },
            };
          }

          return {
            result: {
              ok: true,
              fileName: out.fileName,
              sizeBytes: out.sizeBytes,
            },
            tempFilePath: out.mp4Path,
            downloadFileName: out.fileName,
            downloadContentType: 'video/mp4',
          };
        },
      });

      const queuePosition = mediaRenderQueue.getQueuePosition(job.id);
      res.status(202).json({
        ok: true,
        jobId: job.id,
        status: job.status,
        progress: job.progress,
        stage: queuePosition > 0 ? `Queued (#${queuePosition} in line) for MP4 encoding...` : job.stage,
        queuePosition,
        pollUrl: `/api/jobs/${encodeURIComponent(job.id)}`,
      });
    } catch (err) {
      if (inputPath) await safeUnlink(inputPath);
      const status = (err as { statusCode?: number })?.statusCode || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'MP4 encoding upload failed.' });
    }
  });

  // --- 10. My 3D Shorts Gallery ---
  app.get('/api/3d-shorts/videos', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const list = listUserVideos(auth.uid).map((v) => attachSignedUrls(auth.uid, v));
      res.json({ ok: true, videos: list });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Could not load saved 3D shorts.' });
    }
  });

  app.get('/api/3d-shorts/videos/:videoId/file', async (req, res) => {
    const videoId = String(req.params.videoId || '');
    const qUid = String(req.query.uid || '');
    const qTok = String(req.query.t || '');
    let uid = '';

    if (qUid && qTok && verifySignedMediaToken(qUid, videoId, 'file', qTok)) {
      uid = qUid;
    } else {
      const check = await deps.verifyUser(req).catch(() => ({ ok: false, uid: undefined }));
      if (!check.ok || !check.uid) {
        res.status(401).json({ error: 'Unauthorized video access.' });
        return;
      }
      uid = check.uid;
    }

    const rec = getUserVideoRecord(uid, videoId);
    if (!rec) {
      res.status(404).json({ error: '3D Short not found.' });
      return;
    }
    const filePath = getUserVideoAssetPath(uid, rec.fileName);
    let stat: fs.Stats;
    try {
      stat = await fs.promises.stat(filePath);
    } catch {
      res.status(404).json({ error: 'Rendered MP4 file missing.' });
      return;
    }

    if (req.query.download === '1') {
      const safeDownloadName = rec.title.replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 50) || videoId;
      res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}.mp4"`);
    }

    const streamAndGuard = (stream: fs.ReadStream) => {
      stream.on('error', (streamErr) => {
        console.error('[VideoStream]', streamErr.message);
        if (!res.headersSent) {
          res.status(500).json({ error: 'Failed reading video stream.' });
        } else {
          res.destroy(streamErr);
        }
      });
      res.on('close', () => {
        if (!stream.destroyed) stream.destroy();
      });
      stream.pipe(res);
    };

    const range = req.headers.range;
    if (range) {
      const parts = range.replace(/bytes=/, '').split('-');
      const start = Math.max(0, parseInt(parts[0], 10) || 0);
      const end = parts[1] ? Math.min(stat.size - 1, parseInt(parts[1], 10) || stat.size - 1) : stat.size - 1;
      if (start >= stat.size || start > end) {
        res.status(416).setHeader('Content-Range', `bytes */${stat.size}`).end();
        return;
      }
      const chunkSize = end - start + 1;
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${stat.size}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': chunkSize,
        'Content-Type': 'video/mp4',
      });
      streamAndGuard(fs.createReadStream(filePath, { start, end }));
    } else {
      res.writeHead(200, {
        'Content-Length': stat.size,
        'Content-Type': 'video/mp4',
        'Accept-Ranges': 'bytes',
      });
      streamAndGuard(fs.createReadStream(filePath));
    }
  });

  app.get('/api/3d-shorts/videos/:videoId/thumb', async (req, res) => {
    const videoId = String(req.params.videoId || '');
    const qUid = String(req.query.uid || '');
    const qTok = String(req.query.t || '');
    let uid = '';

    if (qUid && qTok && verifySignedMediaToken(qUid, videoId, 'thumb', qTok)) {
      uid = qUid;
    } else {
      const check = await deps.verifyUser(req).catch(() => ({ ok: false, uid: undefined }));
      if (!check.ok || !check.uid) {
        res.status(401).json({ error: 'Unauthorized thumbnail access.' });
        return;
      }
      uid = check.uid;
    }

    const rec = getUserVideoRecord(uid, videoId);
    if (!rec || !rec.thumbFileName) {
      res.status(404).end();
      return;
    }
    const thumbPath = getUserVideoAssetPath(uid, rec.thumbFileName);
    try {
      await fs.promises.access(thumbPath, fs.constants.R_OK);
    } catch {
      res.status(404).end();
      return;
    }
    res.setHeader('Content-Type', 'image/jpeg');
    const stream = fs.createReadStream(thumbPath);
    stream.on('error', () => {
      if (!res.headersSent) res.status(404).end();
      else res.destroy();
    });
    res.on('close', () => {
      if (!stream.destroyed) stream.destroy();
    });
    stream.pipe(res);
  });

  app.delete('/api/3d-shorts/videos/:videoId', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    try {
      const ok = await deleteUserVideoAsync(auth.uid, String(req.params.videoId || ''));
      if (!ok) {
        res.status(404).json({ error: 'Video not found.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed deleting video.' });
    }
  });

  // --- 11. Real Auto-Post Saved 3D Short to Connected Verified Channel ---
  app.post('/api/3d-shorts/videos/:videoId/autopost', async (req, res) => {
    const auth = await requireAuth(req, res);
    if (!auth) return;
    const videoId = String(req.params.videoId || '');
    const rec = getUserVideoRecord(auth.uid, videoId);
    if (!rec) {
      res.status(404).json({ error: '3D Short not found in your gallery.' });
      return;
    }

    const accountKey = String(req.body?.accountKey || req.body?.platform || '').trim();
    const platform = String(req.body?.platform || accountKey).trim();
    const handle = String(req.body?.handle || platform).trim();

    if (!platform) {
      res.status(400).json({ error: 'Select a connected channel first.' });
      return;
    }

    const forwardedHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
    const rawHost = forwardedHost || String(req.get('host') || '').trim();
    const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
    const appOrigin = (
      rawHost && !/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(rawHost)
        ? `${proto}://${rawHost}`
        : getBackendUrl()
    ).replace(/\/+$/, '');
    const fileToken = createSignedMediaToken(auth.uid, rec.id, 'file');
    const signedVideoUrl = `${appOrigin}/api/3d-shorts/videos/${encodeURIComponent(rec.id)}/file?uid=${encodeURIComponent(auth.uid)}&t=${encodeURIComponent(fileToken)}`;
    const caption = [rec.socialTitle, rec.socialCaption, rec.hashtags.join(' ')].filter(Boolean).join('\n\n');

    const pubRes = await publishLiveToPlatform({
      uid: auth.uid,
      platform,
      externalId: req.body?.externalId ? String(req.body.externalId) : accountKey !== platform ? accountKey : undefined,
      title: rec.socialTitle || rec.title,
      content: caption,
      mediaUrl: signedVideoUrl,
      appOrigin,
    });

    if (!pubRes.ok) {
      res.status(400).json({
        ok: false,
        error: pubRes.error || 'Channel auto-post failed.',
      });
      return;
    }

    const updated = markVideoPosted(auth.uid, rec.id, {
      platform,
      handle,
      liveUrl: pubRes.liveUrl,
    });
    res.json({
      ok: true,
      liveUrl: pubRes.liveUrl,
      video: updated ? attachSignedUrls(auth.uid, updated) : undefined,
    });
  });
}
