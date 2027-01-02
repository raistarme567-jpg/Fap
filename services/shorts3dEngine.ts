import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import type { GoogleGenAI } from '@google/genai';
import {
  readJsonSafe,
  saveRawAudioBase64ToUploads,
  writeJsonAtomic,
  writeJsonAtomicSync,
} from '../utils/safeJsonStore';
import {
  createTempMediaPath,
  safeUnlink,
  writeBase64StreamToFile,
} from './backgroundJobQueue';

const USERS_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'users_data');
const MEDIA_SIGN_SECRET =
  process.env.CREDENTIAL_VAULT_KEY ||
  process.env.GEMINI_API_KEY ||
  crypto.randomBytes(32).toString('hex');

export const ALLOWED_TTS_VOICES = ['Puck', 'Charon', 'Kore', 'Fenrir', 'Zephyr'] as const;
export type TtsVoiceName = (typeof ALLOWED_TTS_VOICES)[number];

export type CharacterEnvironment =
  | 'chai_stall'
  | 'living_room'
  | 'office'
  | 'haunted_haveli'
  | 'village_courtyard'
  | 'school_classroom'
  | 'street_market'
  | 'cricket_ground';

export type CharacterHairStyle =
  | 'short'
  | 'spiky'
  | 'curly'
  | 'bun'
  | 'long'
  | 'bald'
  | 'sidepart'
  | 'ponytail'
  | 'uncle_balding'
  | 'dupatta';

export type CharacterOutfitType =
  | 'kurta'
  | 'shirt'
  | 'tshirt'
  | 'saree'
  | 'hoodie'
  | 'blazer'
  | 'vest'
  | 'sherwani'
  | 'apron'
  | 'tracksuit';

export type CharacterAccessory =
  | 'none'
  | 'glasses'
  | 'sunglasses'
  | 'turban'
  | 'cap'
  | 'bindi'
  | 'headphones'
  | 'tie'
  | 'scarf'
  | 'gamcha';

export type CharacterFacialHair = 'none' | 'mustache' | 'beard' | 'stubble' | 'goatee';
export type CharacterBodyBuild = 'slim' | 'average' | 'stout' | 'tall' | 'kid';
export type CharacterExpression = 'happy' | 'funny' | 'angry' | 'shocked' | 'sad' | 'thinking' | 'smug';
export type CharacterAction =
  | 'idle'
  | 'talk'
  | 'wave'
  | 'laugh'
  | 'jump_shock'
  | 'point'
  | 'angry_shake'
  | 'facepalm'
  | 'think'
  | 'celebrate';
export type CameraAngle =
  | 'wide'
  | 'char1_closeup'
  | 'char2_closeup'
  | 'over_shoulder_1'
  | 'over_shoulder_2'
  | 'dramatic_push'
  | 'dutch_comedy';

export interface CharacterSchema3D {
  id: string;
  name: string;
  role: string;
  gender: 'male' | 'female' | 'neutral';
  ageGroup: 'kid' | 'young' | 'adult' | 'elder';
  personality: string;
  skinColor: string;
  hairStyle: CharacterHairStyle;
  hairColor: string;
  outfitType: CharacterOutfitType;
  outfitPrimary: string;
  outfitSecondary: string;
  shoeColor: string;
  eyeColor: string;
  accessory: CharacterAccessory;
  facialHair: CharacterFacialHair;
  bodyBuild: CharacterBodyBuild;
  defaultExpression: CharacterExpression;
  voiceId: TtsVoiceName;
  voiceStyle: string;
  sampleLine: string;
  sampleAudioBase64?: string;
  sampleAudioUrl?: string;
}

export interface CharacterDuoSlot {
  slotIndex: 1 | 2 | 3;
  duoName: string;
  language: string;
  styleCategory: string;
  environment: CharacterEnvironment;
  environmentLabel: string;
  environmentMood: 'warm_day' | 'sunset' | 'bright_indoor' | 'spooky_night' | 'festive';
  characters: [CharacterSchema3D, CharacterSchema3D];
  createdAt: string;
  updatedAt: string;
}

export interface CharacterIdeaCard {
  id: string;
  duoName: string;
  tagline: string;
  environment: CharacterEnvironment;
  environmentLabel: string;
  char1: { name: string; role: string; personality: string; visualLook: string; gender: 'male' | 'female' | 'neutral'; ageGroup: 'kid' | 'young' | 'adult' | 'elder' };
  char2: { name: string; role: string; personality: string; visualLook: string; gender: 'male' | 'female' | 'neutral'; ageGroup: 'kid' | 'young' | 'adult' | 'elder' };
}

export interface ShortIdeaCard {
  id: string;
  title: string;
  category: string;
  hook: string;
  summary: string;
  punchline: string;
  dialoguePreview: string;
  environment: CharacterEnvironment;
}

export interface ShortScene3D {
  index: number;
  title: string;
  setting: string;
  environment: CharacterEnvironment;
  environmentMood: 'warm_day' | 'sunset' | 'bright_indoor' | 'spooky_night' | 'festive';
  cameraAngle: CameraAngle;
  lineChar1: string;
  lineChar2: string;
  emotionChar1: CharacterExpression;
  emotionChar2: CharacterExpression;
  actionChar1: CharacterAction;
  actionChar2: CharacterAction;
  audioChar1Base64?: string;
  audioChar2Base64?: string;
  durationChar1Sec: number;
  durationChar2Sec: number;
  totalSceneSec: number;
  startSec: number;
  endSec: number;
}

export interface ShortScriptBundle {
  id: string;
  title: string;
  socialTitle: string;
  socialCaption: string;
  hashtags: string[];
  targetDurationSec: number;
  actualDurationSec: number;
  language: string;
  category: string;
  scenes: ShortScene3D[];
}

export interface Saved3DShortRecord {
  id: string;
  ownerId: string;
  title: string;
  socialTitle: string;
  socialCaption: string;
  hashtags: string[];
  durationSec: number;
  language: string;
  duoName: string;
  fileName: string;
  thumbFileName?: string;
  sizeBytes: number;
  createdAt: string;
  postedChannels?: Array<{ platform: string; handle: string; liveUrl?: string; postedAt: string }>;
}

const VALID_ENVIRONMENTS: CharacterEnvironment[] = [
  'chai_stall',
  'living_room',
  'office',
  'haunted_haveli',
  'village_courtyard',
  'school_classroom',
  'street_market',
  'cricket_ground',
];
const VALID_HAIR: CharacterHairStyle[] = [
  'short', 'spiky', 'curly', 'bun', 'long', 'bald', 'sidepart', 'ponytail', 'uncle_balding', 'dupatta',
];
const VALID_OUTFITS: CharacterOutfitType[] = [
  'kurta', 'shirt', 'tshirt', 'saree', 'hoodie', 'blazer', 'vest', 'sherwani', 'apron', 'tracksuit',
];
const VALID_ACCESSORIES: CharacterAccessory[] = [
  'none', 'glasses', 'sunglasses', 'turban', 'cap', 'bindi', 'headphones', 'tie', 'scarf', 'gamcha',
];
const VALID_FACIAL_HAIR: CharacterFacialHair[] = ['none', 'mustache', 'beard', 'stubble', 'goatee'];
const VALID_BUILDS: CharacterBodyBuild[] = ['slim', 'average', 'stout', 'tall', 'kid'];
const VALID_EXPRESSIONS: CharacterExpression[] = ['happy', 'funny', 'angry', 'shocked', 'sad', 'thinking', 'smug'];
const VALID_ACTIONS: CharacterAction[] = [
  'idle', 'talk', 'wave', 'laugh', 'jump_shock', 'point', 'angry_shake', 'facepalm', 'think', 'celebrate',
];
const VALID_ANGLES: CameraAngle[] = [
  'wide', 'char1_closeup', 'char2_closeup', 'over_shoulder_1', 'over_shoulder_2', 'dramatic_push', 'dutch_comedy',
];
const VALID_MOODS = ['warm_day', 'sunset', 'bright_indoor', 'spooky_night', 'festive'] as const;

export const LANGUAGE_TO_BCP47_3D: Record<string, string> = {
  English: 'en-US',
  Hindi: 'hi-IN',
  Hinglish: 'en-IN',
  Urdu: 'ur-PK',
  Bhojpuri: 'hi-IN',
  Khortha: 'hi-IN',
  Tamil: 'ta-IN',
  Telugu: 'te-IN',
  Bengali: 'bn-BD',
  Bangla: 'bn-BD',
  Marathi: 'mr-IN',
  Gujarati: 'gu-IN',
  Punjabi: 'pa-IN',
  Arabic: 'ar-SA',
  Spanish: 'es-ES',
  French: 'fr-FR',
  Indonesian: 'id-ID',
  Portuguese: 'pt-BR',
};

function safeUidDir(uid: string): string {
  const clean = uid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 80);
  if (!clean) throw new Error('Invalid user ID.');
  const dir = path.resolve(USERS_ROOT, clean, 'shorts3d');
  if (!dir.startsWith(USERS_ROOT + path.sep)) {
    throw new Error('Blocked unsafe storage path.');
  }
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function safeFilePath(dir: string, fileName: string): string {
  const cleanName = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '');
  const full = path.resolve(dir, cleanName);
  if (!full.startsWith(dir + path.sep)) {
    throw new Error('Blocked unsafe file path.');
  }
  return full;
}

export function createSignedMediaToken(uid: string, videoId: string, kind: 'file' | 'thumb'): string {
  const exp = Date.now() + 2 * 60 * 60 * 1000; // 2 hours
  const payload = `${uid}:${videoId}:${kind}:${exp}`;
  const sig = crypto.createHmac('sha256', MEDIA_SIGN_SECRET).update(payload).digest('hex');
  return `${exp}.${sig}`;
}

export function verifySignedMediaToken(uid: string, videoId: string, kind: 'file' | 'thumb', token: string): boolean {
  if (!token || !token.includes('.')) return false;
  const [expStr, sig] = token.split('.');
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const payload = `${uid}:${videoId}:${kind}:${exp}`;
  const expected = crypto.createHmac('sha256', MEDIA_SIGN_SECRET).update(payload).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  } catch {
    return false;
  }
}

export function readUserSlots(uid: string): Record<string, CharacterDuoSlot | null> {
  const dir = safeUidDir(uid);
  const file = safeFilePath(dir, 'slots.json');
  const empty: Record<string, CharacterDuoSlot | null> = { '1': null, '2': null, '3': null };
  const parsed = readJsonSafe<Record<string, CharacterDuoSlot | null>>(file, empty);
  return {
    '1': parsed?.['1'] ?? null,
    '2': parsed?.['2'] ?? null,
    '3': parsed?.['3'] ?? null,
  };
}

function externalizeCharacterAudio(char: CharacterSchema3D, slotIndex: number, charIdx: number): CharacterSchema3D {
  const base64 = typeof char.sampleAudioBase64 === 'string' ? char.sampleAudioBase64.trim() : '';
  if (base64.length > 128) {
    const savedUrl = saveRawAudioBase64ToUploads(base64, `slot${slotIndex}_char${charIdx}`);
    if (savedUrl) {
      const { sampleAudioBase64: _stripped, ...rest } = char;
      return { ...rest, sampleAudioUrl: savedUrl };
    }
  }
  if (base64.length === 0) {
    const { sampleAudioBase64: _empty, ...rest } = char;
    return rest;
  }
  return char;
}

export function saveUserSlot(uid: string, slotIndex: 1 | 2 | 3, slot: CharacterDuoSlot): CharacterDuoSlot {
  const dir = safeUidDir(uid);
  const file = safeFilePath(dir, 'slots.json');
  const current = readUserSlots(uid);
  const cleanedChars: [CharacterSchema3D, CharacterSchema3D] = [
    externalizeCharacterAudio(slot.characters[0], slotIndex, 0),
    externalizeCharacterAudio(slot.characters[1], slotIndex, 1),
  ];
  const cleaned: CharacterDuoSlot = {
    ...slot,
    characters: cleanedChars,
    slotIndex,
    updatedAt: new Date().toISOString(),
    createdAt: slot.createdAt || new Date().toISOString(),
  };
  current[String(slotIndex)] = cleaned;
  writeJsonAtomicSync(file, current);
  return cleaned;
}

export function deleteUserSlot(uid: string, slotIndex: 1 | 2 | 3): void {
  const dir = safeUidDir(uid);
  const file = safeFilePath(dir, 'slots.json');
  const current = readUserSlots(uid);
  current[String(slotIndex)] = null;
  writeJsonAtomicSync(file, current);
}

export function listUserVideos(uid: string): Saved3DShortRecord[] {
  const dir = safeUidDir(uid);
  const file = safeFilePath(dir, 'videos.json');
  const list = readJsonSafe<Saved3DShortRecord[]>(file, []);
  return Array.isArray(list) ? list : [];
}

function writeUserVideos(uid: string, list: Saved3DShortRecord[]): void {
  const dir = safeUidDir(uid);
  const file = safeFilePath(dir, 'videos.json');
  writeJsonAtomicSync(file, list);
}

export function getUserVideoRecord(uid: string, videoId: string): Saved3DShortRecord | null {
  return listUserVideos(uid).find((v) => v.id === videoId) || null;
}

export function getUserVideoAssetPath(uid: string, fileName: string): string {
  const dir = safeUidDir(uid);
  return safeFilePath(dir, fileName);
}

export function deleteUserVideo(uid: string, videoId: string): boolean {
  const list = listUserVideos(uid);
  const target = list.find((v) => v.id === videoId);
  if (!target) return false;
  const dir = safeUidDir(uid);
  try {
    const mp4 = safeFilePath(dir, target.fileName);
    void safeUnlink(mp4);
  } catch { /* ignore */ }
  if (target.thumbFileName) {
    try {
      const th = safeFilePath(dir, target.thumbFileName);
      void safeUnlink(th);
    } catch { /* ignore */ }
  }
  writeUserVideos(uid, list.filter((v) => v.id !== videoId));
  return true;
}

export async function deleteUserVideoAsync(uid: string, videoId: string): Promise<boolean> {
  const list = listUserVideos(uid);
  const target = list.find((v) => v.id === videoId);
  if (!target) return false;
  const dir = safeUidDir(uid);
  await Promise.all([
    safeUnlink(safeFilePath(dir, target.fileName)),
    target.thumbFileName ? safeUnlink(safeFilePath(dir, target.thumbFileName)) : Promise.resolve(),
  ]);
  await writeJsonAtomic(safeFilePath(dir, 'videos.json'), list.filter((v) => v.id !== videoId));
  return true;
}

export function markVideoPosted(
  uid: string,
  videoId: string,
  entry: { platform: string; handle: string; liveUrl?: string },
): Saved3DShortRecord | null {
  const list = listUserVideos(uid);
  const idx = list.findIndex((v) => v.id === videoId);
  if (idx === -1) return null;
  const posted = list[idx].postedChannels || [];
  posted.unshift({ ...entry, postedAt: new Date().toISOString() });
  list[idx] = { ...list[idx], postedChannels: posted.slice(0, 12) };
  writeUserVideos(uid, list);
  return list[idx];
}

export function extractJsonFromText(raw: string): unknown {
  const cleaned = raw.trim();
  const fenced = cleaned.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : cleaned;
  try {
    return JSON.parse(candidate);
  } catch {
    const startObj = candidate.indexOf('{');
    const startArr = candidate.indexOf('[');
    const start =
      startObj === -1 ? startArr : startArr === -1 ? startObj : Math.min(startObj, startArr);
    const end = Math.max(candidate.lastIndexOf('}'), candidate.lastIndexOf(']'));
    if (start !== -1 && end > start) {
      return JSON.parse(candidate.slice(start, end + 1));
    }
    throw new Error('AI returned malformed JSON.');
  }
}

function clampHex(value: unknown, fallback: string): string {
  const s = typeof value === 'string' ? value.trim() : '';
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s : fallback;
}

function pickEnum<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  const s = typeof value === 'string' ? value.trim() : '';
  return (allowed as readonly string[]).includes(s) ? (s as T) : fallback;
}

export function normalizeCharacter(raw: Record<string, unknown>, idx: 0 | 1): CharacterSchema3D {
  const defaultVoice: TtsVoiceName = idx === 0 ? 'Charon' : 'Puck';
  const defaultSkin = idx === 0 ? '#D49A6A' : '#E0AE80';
  const defaultOutfitP = idx === 0 ? '#D97706' : '#2563EB';
  const defaultOutfitS = idx === 0 ? '#FEF3C7' : '#DBEAFE';
  return {
    id: typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim().slice(0, 40) : `char_${idx + 1}_${crypto.randomBytes(3).toString('hex')}`,
    name: String(raw.name || (idx === 0 ? 'Kaka' : 'Bunty')).trim().slice(0, 32),
    role: String(raw.role || (idx === 0 ? 'Elder Lead' : 'Sidekick')).trim().slice(0, 40),
    gender: pickEnum(raw.gender, ['male', 'female', 'neutral'] as const, 'male'),
    ageGroup: pickEnum(raw.ageGroup, ['kid', 'young', 'adult', 'elder'] as const, idx === 0 ? 'elder' : 'young'),
    personality: String(raw.personality || 'Expressive, witty, memorable').trim().slice(0, 140),
    skinColor: clampHex(raw.skinColor, defaultSkin),
    hairStyle: pickEnum(raw.hairStyle, VALID_HAIR, idx === 0 ? 'uncle_balding' : 'spiky'),
    hairColor: clampHex(raw.hairColor, idx === 0 ? '#52525B' : '#1C1917'),
    outfitType: pickEnum(raw.outfitType, VALID_OUTFITS, idx === 0 ? 'kurta' : 'tshirt'),
    outfitPrimary: clampHex(raw.outfitPrimary, defaultOutfitP),
    outfitSecondary: clampHex(raw.outfitSecondary, defaultOutfitS),
    shoeColor: clampHex(raw.shoeColor, '#292524'),
    eyeColor: clampHex(raw.eyeColor, '#1C1917'),
    accessory: pickEnum(raw.accessory, VALID_ACCESSORIES, idx === 0 ? 'glasses' : 'none'),
    facialHair: pickEnum(raw.facialHair, VALID_FACIAL_HAIR, idx === 0 ? 'mustache' : 'none'),
    bodyBuild: pickEnum(raw.bodyBuild, VALID_BUILDS, idx === 0 ? 'stout' : 'slim'),
    defaultExpression: pickEnum(raw.defaultExpression, VALID_EXPRESSIONS, idx === 0 ? 'smug' : 'happy'),
    voiceId: pickEnum(raw.voiceId, ALLOWED_TTS_VOICES, defaultVoice),
    voiceStyle: String(raw.voiceStyle || (idx === 0 ? 'warm, confident, slightly comedic elder voice' : 'energetic, expressive young voice')).trim().slice(0, 140),
    sampleLine: String(raw.sampleLine || 'Hello! Ready to shoot our viral 3D short!').trim().slice(0, 180),
    sampleAudioBase64: typeof raw.sampleAudioBase64 === 'string' ? raw.sampleAudioBase64 : undefined,
    sampleAudioUrl: typeof raw.sampleAudioUrl === 'string' && raw.sampleAudioUrl.startsWith('/') ? raw.sampleAudioUrl : undefined,
  };
}

export function pickVoiceForCharacter(gender: string, ageGroup: string, slot: 0 | 1): TtsVoiceName {
  if (gender === 'female') return slot === 0 ? 'Kore' : 'Zephyr';
  if (ageGroup === 'elder') return 'Charon';
  if (ageGroup === 'kid') return 'Puck';
  return slot === 0 ? 'Fenrir' : 'Puck';
}

export function sanitizeEnv(env: unknown): CharacterEnvironment {
  return pickEnum(env, VALID_ENVIRONMENTS, 'chai_stall');
}

export function sanitizeMood(mood: unknown): 'warm_day' | 'sunset' | 'bright_indoor' | 'spooky_night' | 'festive' {
  return pickEnum(mood, VALID_MOODS, 'warm_day');
}

export function sanitizeAction(a: unknown): CharacterAction {
  return pickEnum(a, VALID_ACTIONS, 'talk');
}

export function sanitizeExpression(e: unknown): CharacterExpression {
  return pickEnum(e, VALID_EXPRESSIONS, 'happy');
}

export function sanitizeCameraAngle(c: unknown): CameraAngle {
  return pickEnum(c, VALID_ANGLES, 'wide');
}

export function getWavDurationSeconds(base64Audio: string): number {
  try {
    const buf = Buffer.from(base64Audio, 'base64');
    if (buf.length < 44) return 2.4;
    // Standard RIFF/WAVE header check
    const riff = buf.toString('ascii', 0, 4);
    const wave = buf.toString('ascii', 8, 12);
    if (riff !== 'RIFF' || wave !== 'WAVE') {
      // Fallback estimate for raw 24kHz mono 16-bit PCM
      return Math.max(1.2, Number((buf.length / (24000 * 2)).toFixed(2)));
    }
    const byteRate = buf.readUInt32LE(28);
    if (!byteRate) return 2.4;
    // Locate data chunk
    let offset = 12;
    let dataSize = buf.length - 44;
    while (offset + 8 <= buf.length) {
      const chunkId = buf.toString('ascii', offset, offset + 4);
      const chunkSize = buf.readUInt32LE(offset + 4);
      if (chunkId === 'data') {
        dataSize = chunkSize;
        break;
      }
      offset += 8 + chunkSize;
    }
    return Math.max(1.1, Math.min(18, Number((dataSize / byteRate).toFixed(2))));
  } catch {
    return 2.4;
  }
}

export function estimateSpeechSeconds(text: string): number {
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.max(1.4, Math.min(10, Number((words * 0.42 + 0.5).toFixed(2))));
}

export async function synthesizeTtsWav(
  audioClient: GoogleGenAI | null,
  params: {
    text: string;
    voice: TtsVoiceName;
    language: string;
    style?: string;
  },
): Promise<{ audioBase64?: string; durationSec: number; error?: string }> {
  const cleanText = params.text.trim().slice(0, 600);
  if (!cleanText) return { durationSec: 0 };
  if (!audioClient) {
    return {
      durationSec: estimateSpeechSeconds(cleanText),
      error: 'Gemini TTS client not configured on server.',
    };
  }
  const bcp47 = LANGUAGE_TO_BCP47_3D[params.language] || (params.language.includes('-') ? params.language : 'en-US');
  const voice = ALLOWED_TTS_VOICES.includes(params.voice) ? params.voice : 'Puck';
  try {
    const interaction = await audioClient.interactions.create({
      model: 'gemini-3.8-flash-lite-tts',
      input: [
        {
          type: 'text',
          text: cleanText,
          annotations: [
            {
              type: 'speech_metadata',
              style: params.style || 'expressive, animated 3D cartoon character voice acting',
            },
          ],
        },
      ],
      response_format: { type: 'audio' },
      generation_config: {
        speech_config: [{ language: bcp47, voice }],
      },
      store: false,
    });
    const audioBase64 = (interaction as unknown as { output_audio?: { data?: string } }).output_audio?.data;
    if (!audioBase64) {
      return {
        durationSec: estimateSpeechSeconds(cleanText),
        error: 'TTS returned empty audio.',
      };
    }
    return {
      audioBase64,
      durationSec: getWavDurationSeconds(audioBase64),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'TTS synthesis failed';
    return {
      durationSec: estimateSpeechSeconds(cleanText),
      error: msg,
    };
  }
}

function parseFfmpegTimeSec(line: string): number | null {
  const match = line.match(/time=(\d+):(\d+):(\d+(?:\.\d+)?)/);
  if (!match) return null;
  const h = Number(match[1]) || 0;
  const m = Number(match[2]) || 0;
  const s = Number(match[3]) || 0;
  return h * 3600 + m * 60 + s;
}

function runFfmpegWithProgress(params: {
  inputPath: string;
  outputPath: string;
  expectedDurationSec: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  onProgress?: (pct: number, stage: string) => void;
}): Promise<void> {
  const args = [
    '-y',
    '-hide_banner',
    '-loglevel',
    'info',
    '-i',
    params.inputPath,
    '-vf',
    'scale=trunc(iw/2)*2:trunc(ih/2)*2',
    '-c:v',
    'libx264',
    '-preset',
    'veryfast',
    '-crf',
    '23',
    '-pix_fmt',
    'yuv420p',
    '-c:a',
    'aac',
    '-b:a',
    '128k',
    '-ar',
    '44100',
    '-movflags',
    '+faststart',
    params.outputPath,
  ];

  return new Promise<void>((resolve, reject) => {
    const child = spawn('ffmpeg', args, { stdio: ['ignore', 'ignore', 'pipe'] });
    const stderrTail: string[] = [];
    let settled = false;
    const targetDur = Math.max(1, params.expectedDurationSec || 1);

    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (params.signal) params.signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve();
    };

    const killChild = () => {
      try {
        if (!child.killed) child.kill('SIGKILL');
      } catch {
        // ignore kill race
      }
    };

    const onAbort = () => {
      killChild();
      finish(new Error('FFmpeg encoding aborted due to timeout or cancellation.'));
    };

    if (params.signal) {
      if (params.signal.aborted) {
        onAbort();
        return;
      }
      params.signal.addEventListener('abort', onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      killChild();
      finish(new Error('FFmpeg encoding timed out.'));
    }, params.timeoutMs ?? 120_000);
    timer.unref?.();

    child.stderr.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      if (stderrTail.length < 24) {
        stderrTail.push(text.slice(-300));
      } else {
        stderrTail.shift();
        stderrTail.push(text.slice(-300));
      }
      const sec = parseFfmpegTimeSec(text);
      if (sec !== null && params.onProgress) {
        const ratio = Math.max(0, Math.min(0.99, sec / targetDur));
        const pct = Math.round(12 + ratio * 78);
        params.onProgress(pct, `Encoding H.264/AAC MP4 (${Math.round(ratio * 100)}%)...`);
      }
    });

    child.stderr.on('error', () => {
      // avoid unhandled stream error crashes
    });

    child.once('error', (err) => {
      finish(new Error(`Could not start FFmpeg encoder: ${err.message}`));
    });

    child.once('close', (code) => {
      if (code === 0) {
        finish();
      } else {
        const detail = stderrTail.join(' ').replace(/\s+/g, ' ').trim().slice(-240);
        finish(new Error(`FFmpeg exited with code ${code ?? 'unknown'}${detail ? `: ${detail}` : ''}`));
      }
    });
  });
}

/**
 * Memory-safe, streaming FFmpeg transcode that operates strictly on disk paths.
 * Never buffers input or output videos in RAM, reports real-time progress,
 * and deletes temporary input/partial files unconditionally in `finally`.
 */
export async function transcodeFileToMp4AndSave(params: {
  uid: string;
  inputPath: string;
  title: string;
  socialTitle: string;
  socialCaption: string;
  hashtags: string[];
  durationSec: number;
  language: string;
  duoName: string;
  thumbBase64?: string;
  saveToGallery: boolean;
  signal?: AbortSignal;
  onProgress?: (pct: number, stage: string) => void;
}): Promise<{ record?: Saved3DShortRecord; mp4Path: string; fileName: string; sizeBytes: number }> {
  const videoId = `s3d_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const outputFileName = `${videoId}.mp4`;
  let targetDir = '';
  let outputPath = '';
  let succeeded = false;

  try {
    if (params.saveToGallery) {
      const clean = params.uid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 80);
      if (!clean) throw new Error('Invalid user ID.');
      targetDir = path.resolve(USERS_ROOT, clean, 'shorts3d');
      if (!targetDir.startsWith(USERS_ROOT + path.sep)) {
        throw new Error('Blocked unsafe storage path.');
      }
      await fs.promises.mkdir(targetDir, { recursive: true });
      outputPath = safeFilePath(targetDir, outputFileName);
    } else {
      outputPath = await createTempMediaPath(`out_${videoId}`, 'mp4');
    }

    params.onProgress?.(10, 'Starting streaming FFmpeg H.264 encoder...');
    await runFfmpegWithProgress({
      inputPath: params.inputPath,
      outputPath,
      expectedDurationSec: params.durationSec,
      timeoutMs: 120_000,
      signal: params.signal,
      onProgress: params.onProgress,
    });

    const stat = await fs.promises.stat(outputPath);

    let thumbFileName: string | undefined;
    if (params.saveToGallery && params.thumbBase64 && targetDir) {
      params.onProgress?.(92, 'Saving video thumbnail...');
      const cleanB64 = params.thumbBase64.replace(/^data:image\/[a-zA-Z0-9.+-]+;base64,/i, '');
      if (cleanB64.length > 50 && cleanB64.length < 4_500_000) {
        thumbFileName = `${videoId}_thumb.jpg`;
        await writeBase64StreamToFile(cleanB64, safeFilePath(targetDir, thumbFileName), 4 * 1024 * 1024);
      }
    }

    if (params.saveToGallery) {
      params.onProgress?.(96, 'Saving short to gallery metadata...');
      const record: Saved3DShortRecord = {
        id: videoId,
        ownerId: params.uid,
        title: params.title.trim().slice(0, 120) || '3D Short Video',
        socialTitle: params.socialTitle.trim().slice(0, 120) || params.title.trim().slice(0, 120),
        socialCaption: params.socialCaption.trim().slice(0, 1500),
        hashtags: params.hashtags.slice(0, 20),
        durationSec: Math.max(1, Math.round(params.durationSec)),
        language: params.language.slice(0, 40),
        duoName: params.duoName.slice(0, 80),
        fileName: outputFileName,
        thumbFileName,
        sizeBytes: stat.size,
        createdAt: new Date().toISOString(),
        postedChannels: [],
      };
      const existing = listUserVideos(params.uid);
      await writeJsonAtomic(safeFilePath(targetDir, 'videos.json'), [record, ...existing].slice(0, 50));
      succeeded = true;
      return { record, mp4Path: outputPath, fileName: outputFileName, sizeBytes: stat.size };
    }

    succeeded = true;
    return { mp4Path: outputPath, fileName: outputFileName, sizeBytes: stat.size };
  } finally {
    // Always remove temporary input stream file regardless of success or failure
    await safeUnlink(params.inputPath);
    if (!succeeded && outputPath) {
      await safeUnlink(outputPath);
    }
  }
}

export async function transcodeToMp4AndSave(params: {
  uid: string;
  rawVideoBuffer: Buffer;
  inputExt: 'webm' | 'mp4';
  title: string;
  socialTitle: string;
  socialCaption: string;
  hashtags: string[];
  durationSec: number;
  language: string;
  duoName: string;
  thumbBase64?: string;
  saveToGallery: boolean;
}): Promise<{ record?: Saved3DShortRecord; mp4Path: string; fileName: string; sizeBytes: number }> {
  const tmpInput = await createTempMediaPath('in_buf', params.inputExt);
  await fs.promises.writeFile(tmpInput, params.rawVideoBuffer);
  return transcodeFileToMp4AndSave({
    uid: params.uid,
    inputPath: tmpInput,
    title: params.title,
    socialTitle: params.socialTitle,
    socialCaption: params.socialCaption,
    hashtags: params.hashtags,
    durationSec: params.durationSec,
    language: params.language,
    duoName: params.duoName,
    thumbBase64: params.thumbBase64,
    saveToGallery: params.saveToGallery,
  });
}
