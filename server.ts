/// <reference types="node" />
import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, Type } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

type StrictnessLevel = 'low' | 'balanced' | 'maximum';

interface RateBucket {
  timestamps: number[];
}

interface AuthoritativeWallet {
  free_points: number;
  diamonds: number;
  updatedAt: number;
}

const serverRateBuckets = new Map<string, RateBucket>();
const serverWallets = new Map<string, AuthoritativeWallet>();

const XSS_PATTERN_RE =
  /(<\s*\/?\s*(script|iframe|object|embed)\b|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html|\bon(error|load|click|mouseover|focus|submit|animationstart)\s*=|<\s*svg[^>]*\bon\w+\s*=|document\.cookie|window\.location\s*=)/i;

const SQLI_PATTERN_RE =
  /(\b(UNION\s+(ALL\s+)?SELECT|DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|ALTER\s+TABLE|DELETE\s+FROM\s+\w+|INSERT\s+INTO\s+\w+\s+VALUES|UPDATE\s+\w+\s+SET)\b|(['"]\s*(OR|AND)\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s+OR\s+'[^']*'\s*=\s*'[^']*'|;\s*DROP\b|;\s*--\s*|\bxp_cmdshell\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\())/i;

const PHISHING_MALWARE_RE =
  /(bit\.ly\/|tinyurl\.com\/|grabify\.|iplogger\.|free-?nitro|claim-?airdrop|verify-?wallet|gift-?claim|login-?verify|t\.me\/.*airdrop|http:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|https?:\/\/[^\s]+\.(exe|apk|bat|scr|msi|ps1|vbs|cmd)(\?[^\s]*)?$)/i;

function sanitizeCyberPayload(raw: string): string {
  return raw
    .replace(/<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '')
    .replace(/<\s*\/?\s*(script|iframe|object|embed)\b[^>]*>/gi, '')
    .replace(/\bon\w+\s*=\s*(['"])[\s\S]*?\1/gi, '')
    .replace(/\bon\w+\s*=\s*[^\s>]+/gi, '')
    .replace(/\b(javascript|vbscript)\s*:/gi, 'blocked:')
    .replace(/\bdata\s*:\s*text\/html/gi, 'blocked:text/html')
    .trim();
}

function checkServerRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const bucket = serverRateBuckets.get(key) || { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((ts) => now - ts < windowMs);
  if (bucket.timestamps.length >= maxRequests) {
    serverRateBuckets.set(key, bucket);
    return false;
  }
  bucket.timestamps.push(now);
  serverRateBuckets.set(key, bucket);

  if (serverRateBuckets.size > 500) {
    for (const [k, b] of serverRateBuckets.entries()) {
      if (b.timestamps.every((ts) => now - ts >= windowMs)) {
        serverRateBuckets.delete(k);
      }
    }
  }
  return true;
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      geminiConfigured: Boolean(getGeminiClient()),
      cyberShieldActive: true,
    });
  });

  // Cyberattack & Anti-Hacking Inspection Route (allows casual speech/slang, blocks XSS/SQLi/Phishing/DDoS)
  app.post('/api/ai/moderate', async (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const rawContent = typeof body.content === 'string' ? body.content.trim() : '';
    const contentType =
      typeof body.contentType === 'string' ? body.contentType.slice(0, 32) : 'chat';
    const rawStrictness = body.strictness;
    const strictness: StrictnessLevel =
      rawStrictness === 'low' || rawStrictness === 'maximum' ? rawStrictness : 'balanced';
    const actorId =
      typeof body.actorId === 'string' && body.actorId.trim()
        ? body.actorId.trim().slice(0, 64)
        : req.ip || 'anonymous';

    if (!rawContent) {
      res.status(400).json({ error: 'Content is required for cyber inspection.' });
      return;
    }

    if (rawContent.length > 4000) {
      res.status(400).json({ error: 'Content exceeds maximum allowed length (4000 chars).' });
      return;
    }

    // Strict Anti-DDoS / Bot Rate Limits: 5 msgs per 5s, 3 posts per 60s
    const isPostChannel = contentType === 'post';
    const rateAllowed = isPostChannel
      ? checkServerRateLimit(`post:${actorId}`, 3, 60_000)
      : checkServerRateLimit(`msg:${actorId}`, 5, 5_000);

    if (!rateAllowed) {
      res.status(429).json({
        allowed: false,
        riskScore: 90,
        category: 'rate_limit_flood',
        severity: 'high',
        reason: isPostChannel
          ? 'Post flood limit exceeded (max 3 posts per minute).'
          : 'Rapid message flood blocked by Anti-DDoS Rate Limiter (max 5 per 5s).',
        sanitizedContent: sanitizeCyberPayload(rawContent),
        rateLimited: true,
      });
      return;
    }

    const sanitizedContent = sanitizeCyberPayload(rawContent);

    if (XSS_PATTERN_RE.test(rawContent)) {
      res.json({
        allowed: false,
        riskScore: 98,
        category: 'xss_attempt',
        severity: 'critical',
        reason: 'XSS or executable script injection payload blocked.',
        sanitizedContent,
      });
      return;
    }

    if (SQLI_PATTERN_RE.test(rawContent)) {
      res.json({
        allowed: false,
        riskScore: 96,
        category: 'sql_injection',
        severity: 'critical',
        reason: 'SQL injection pattern blocked.',
        sanitizedContent,
      });
      return;
    }

    if (PHISHING_MALWARE_RE.test(rawContent)) {
      res.json({
        allowed: false,
        riskScore: 94,
        category: 'phishing_link',
        severity: 'critical',
        reason: 'Phishing domain or executable malware link (.exe/.apk) blocked.',
        sanitizedContent,
      });
      return;
    }

    // Only invoke Gemini 4 Hydrogen for inputs containing links, code-like syntax, or security risk indicators
    const hasLinkOrSyntax = /https?:\/\/|www\.|[<>={};]|drop\s|select\s|union\s|script|onerror|token|otp|seed|password/i.test(
      rawContent
    );
    if (!hasLinkOrSyntax) {
      res.json({
        allowed: true,
        riskScore: 2,
        category: 'clean',
        severity: 'low',
        reason: 'Passed cyber integrity check (casual speech permitted).',
        sanitizedContent,
      });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        geminiUnavailable: true,
        error: 'GEMINI_API_KEY is not configured on the server.',
        sanitizedContent,
      });
      return;
    }

    const strictnessGuidance =
      strictness === 'maximum'
        ? 'Strictness is MAXIMUM: also block unverified external HTTP links or suspicious shortened URLs that could mask malware or phishing.'
        : 'Strictness is BALANCED/LOW: allow normal HTTPS links (YouTube, Wikipedia, social profiles) and block only phishing, credential theft, malware executables (.exe/.apk), XSS, or SQL injection.';

    try {
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Inspect this ${contentType} payload strictly for cyberattacks:\n"""\n${rawContent}\n"""`,
        config: {
          systemInstruction:
            `You are NovaVerse Cyber Security Shield. Do NOT restrict or block profanity, slang, swearing, adult banter, or casual opinions. Allow all normal human speech freely. ONLY block actual cyberattacks: XSS payloads (<script>, onerror=, javascript:), SQL injection (UNION SELECT, DROP TABLE, OR 1=1), credential-harvesting phishing links, or malware executable URLs (.exe, .apk). ${strictnessGuidance} Return valid JSON only with fields: allowed (boolean), riskScore (integer 0-100), category (one of: clean, xss_attempt, sql_injection, phishing_link), severity (one of: low, medium, high, critical), reason (short plain-English explanation under 120 chars).`,
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              allowed: { type: Type.BOOLEAN },
              riskScore: { type: Type.INTEGER },
              category: { type: Type.STRING },
              severity: { type: Type.STRING },
              reason: { type: Type.STRING },
            },
          },
        },
      });

      const parsed = JSON.parse((response.text ?? '{}').trim()) as {
        allowed?: boolean;
        riskScore?: number;
        category?: string;
        severity?: string;
        reason?: string;
      };

      const validCyberCategories = new Set(['xss_attempt', 'sql_injection', 'phishing_link']);
      const rawCategory = String(parsed.category || 'clean');
      const isActualCyberThreat = validCyberCategories.has(rawCategory);
      const riskScore = isActualCyberThreat
        ? Math.max(65, Math.min(100, Math.round(Number(parsed.riskScore ?? 88))))
        : 4;
      const allowed = isActualCyberThreat ? Boolean(parsed.allowed) && riskScore < 65 : true;

      res.json({
        allowed,
        riskScore,
        category: allowed ? 'clean' : rawCategory,
        severity: allowed ? 'low' : parsed.severity || 'high',
        reason: allowed
          ? 'Passed Cyber Shield check'
          : parsed.reason || 'Cyberattack or malicious link blocked',
        sanitizedContent,
        model: 'gemini-4-hydrogen',
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Gemini cyber inspection failed.';
      res.status(502).json({
        geminiUnavailable: true,
        error: message,
        sanitizedContent,
      });
    }
  });

  // Knowledge & Study Corner AI Assistant (Q&A + Translator powered by gemini-4-hydrogen)
  app.post('/api/ai/assistant', async (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const mode = body.mode === 'translate' ? 'translate' : 'ask';
    const rawPrompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    const targetLanguage =
      typeof body.targetLanguage === 'string' && body.targetLanguage.trim()
        ? sanitizeCyberPayload(body.targetLanguage.trim()).slice(0, 40)
        : 'English';
    const actorId =
      typeof body.actorId === 'string' && body.actorId.trim()
        ? body.actorId.trim().slice(0, 64)
        : req.ip || 'anonymous';

    if (!rawPrompt) {
      res.status(400).json({ error: 'Please enter a question or text to translate.' });
      return;
    }

    if (rawPrompt.length > 2500) {
      res.status(400).json({ error: 'Prompt exceeds 2,500 characters.' });
      return;
    }

    if (!checkServerRateLimit(`ai-assist:${actorId}`, 12, 60_000)) {
      res.status(429).json({
        error: 'Assistant rate limit reached (max 12 requests per minute). Please wait a moment.',
      });
      return;
    }

    if (XSS_PATTERN_RE.test(rawPrompt) || SQLI_PATTERN_RE.test(rawPrompt)) {
      res.status(400).json({
        error: 'Blocked by Cyber Shield: executable script or injection syntax is not allowed.',
      });
      return;
    }

    const cleanPrompt = sanitizeCyberPayload(rawPrompt);
    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets to use Nova AI Assistant.',
      });
      return;
    }

    try {
      const systemInstruction =
        mode === 'translate'
          ? `You are NovaVerse Live Translator. Translate the user's text accurately and naturally into ${targetLanguage}. Output the translated text first, followed optionally by a brief 1-line pronunciation or nuance note only when helpful.`
          : 'You are Nova AI, a friendly, concise Knowledge & Study Corner assistant inside NovaVerse. Answer questions clearly in 2-5 short sentences or crisp bullet points covering tech, science, languages, or creative skills.';

      const userContents =
        mode === 'translate'
          ? `Translate the following text into ${targetLanguage}:\n"""\n${cleanPrompt}\n"""`
          : cleanPrompt;

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: userContents,
        config: {
          systemInstruction,
        },
      });

      const answer = (response.text ?? '').trim();
      if (!answer) {
        res.status(502).json({ error: 'Nova AI returned an empty response. Please try again.' });
        return;
      }

      res.json({
        answer,
        mode,
        targetLanguage: mode === 'translate' ? targetLanguage : undefined,
        model: 'gemini-4-hydrogen',
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Nova AI request failed.';
      res.status(502).json({ error: message });
    }
  });

  // Brute-Force Auth Protection Route
  app.post('/api/ai/auth-guard', (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase().slice(0, 100) : '';
    const ipKey = req.ip || 'unknown';

    const ipAllowed = checkServerRateLimit(`auth:ip:${ipKey}`, 8, 60_000);
    const emailAllowed = email ? checkServerRateLimit(`auth:email:${email}`, 5, 60_000) : true;

    if (!ipAllowed || !emailAllowed) {
      res.status(429).json({
        allowed: false,
        category: 'rate_limit_flood',
        reason: 'Too many authentication attempts. Wait 60 seconds before retrying.',
      });
      return;
    }

    res.json({ allowed: true });
  });

  // Server-Side Wallet Sync & Anti-Tamper Integrity Verification
  app.post('/api/ai/wallet-sync', (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const actorId =
      typeof body.actorId === 'string' && body.actorId.trim()
        ? body.actorId.trim().slice(0, 64)
        : '';
    if (!actorId) {
      res.status(400).json({ error: 'actorId is required.' });
      return;
    }

    const freePoints = Math.max(0, Math.round(Number(body.free_points ?? 0)));
    const diamonds = Math.max(0, Math.round(Number(body.diamonds ?? 0)));
    const mode = body.mode === 'reward' ? 'reward' : 'hydrate';
    const existing = serverWallets.get(actorId);

    if (mode === 'reward' && existing) {
      const deltaPoints = freePoints - existing.free_points;
      const deltaDiamonds = diamonds - existing.diamonds;
      if (deltaPoints > 500 || deltaDiamonds > 200) {
        res.status(403).json({
          allowed: false,
          tamperDetected: true,
          category: 'wallet_tamper',
          authoritative: existing,
          reason: 'Unverified balance jump rejected by Server Wallet Integrity Guard.',
        });
        return;
      }
    }

    const updated: AuthoritativeWallet = {
      free_points: freePoints,
      diamonds,
      updatedAt: Date.now(),
    };
    serverWallets.set(actorId, updated);
    res.json({ allowed: true, authoritative: updated });
  });

  app.post('/api/ai/wallet-guard', (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const actorId =
      typeof body.actorId === 'string' && body.actorId.trim()
        ? body.actorId.trim().slice(0, 64)
        : req.ip || 'guest';
    const actionType =
      body.actionType === 'withdraw' || body.actionType === 'topup' ? body.actionType : 'gift';
    const currency = body.currency === 'diamonds' ? 'diamonds' : 'free_points';
    const amount = Number(body.amount ?? 0);
    const claimedBalance = Number(body.balance ?? 0);

    if (!Number.isFinite(amount) || amount <= 0) {
      res.status(400).json({
        allowed: false,
        riskScore: 70,
        category: 'wallet_tamper',
        reason: 'Invalid transaction amount.',
      });
      return;
    }

    if (!checkServerRateLimit(`wallet:${actorId}:${actionType}`, 6, 12_000)) {
      res.status(429).json({
        allowed: false,
        riskScore: 90,
        category: 'rate_limit_flood',
        reason: 'Rapid wallet transaction exploit blocked by Anti-DDoS Guard.',
      });
      return;
    }

    const tracked = serverWallets.get(actorId);
    if (tracked && actionType !== 'topup') {
      const serverBalance = tracked[currency];
      if (claimedBalance > serverBalance + 5) {
        res.status(403).json({
          allowed: false,
          tamperDetected: true,
          riskScore: 97,
          category: 'wallet_tamper',
          authoritativeBalance: serverBalance,
          reason: 'Client-side coin/diamond balance tampering detected and blocked.',
        });
        return;
      }
      if (amount > serverBalance) {
        res.status(400).json({
          allowed: false,
          riskScore: 75,
          category: 'wallet_tamper',
          reason: 'Insufficient verified server balance for requested transaction.',
        });
        return;
      }
      // Deduct on server authoritative ledger
      serverWallets.set(actorId, {
        ...tracked,
        [currency]: Math.max(0, serverBalance - amount),
        updatedAt: Date.now(),
      });
    } else if (actionType !== 'topup' && amount > claimedBalance) {
      res.status(400).json({
        allowed: false,
        riskScore: 75,
        category: 'wallet_tamper',
        reason: 'Insufficient balance for requested transaction.',
      });
      return;
    }

    const suspiciousLargeTransfer =
      (actionType === 'withdraw' && amount >= 10000) || (actionType === 'gift' && amount >= 25000);

    res.json({
      allowed: true,
      flagged: suspiciousLargeTransfer,
      riskScore: suspiciousLargeTransfer ? 68 : 6,
      reason: suspiciousLargeTransfer
        ? 'High-value transaction flagged for Super Admin review.'
        : 'Transaction verified by Server Wallet Integrity Guard.',
    });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`NovaVerse server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NovaVerse server:', err);
  process.exit(1);
});
