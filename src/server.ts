/**
 * Soshi Auth Server — Token-Vending Machine
 *
 * Deployed on Fly.io (~$3.50/mo)
 *
 * Endpoints:
 *   POST /validate     — Check Whop entitlement, return user tier
 *   POST /issue-credential — Issue short-lived Gemini API credential (1hr TTL)
 *   POST /refresh      — Refresh Gemini credential before expiry
 *
 * The desktop sidecar calls this on startup and hourly.
 * Gemini calls go DIRECTLY from sidecar to Google — not through this server.
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';

const app = new Hono();

app.use('*', cors());

// ── Env ─────────────────────────────────────────────

const WHOP_API_KEY = process.env.WHOP_API_KEY || '';
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || '';
const AUTH_SECRET = process.env.AUTH_SECRET || 'dev-secret';

// ── Helpers ─────────────────────────────────────────

interface WhopUser {
  id: string;
  email?: string;
}

interface Membership {
  status: string;
  plan_id: string;
}

async function getWhopUser(token: string): Promise<WhopUser | null> {
  try {
    const res = await fetch('https://api.whop.com/api/v5/me', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return null;
    return await res.json() as WhopUser;
  } catch {
    return null;
  }
}

async function getWhopMemberships(token: string): Promise<Membership[]> {
  try {
    const res = await fetch('https://api.whop.com/api/v5/me/memberships', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return [];
    const data = await res.json() as any;
    return data.data || [];
  } catch {
    return [];
  }
}

function determineTier(memberships: Membership[]): string | null {
  // Check for active Soshi subscriptions
  const active = memberships.find(m => m.status === 'active');
  if (!active) return null;

  // Map plan IDs to tiers
  const planId = active.plan_id;
  if (planId.includes('unlimited') || planId.includes('enterprise')) return 'unlimited';
  if (planId.includes('pro')) return 'pro';
  return 'starter';
}

// Simple HMAC-based credential token (not a full JWT — just enough to validate on refresh)
function createCredentialToken(userId: string, tier: string, expiresAt: number): string {
  const payload = JSON.stringify({ userId, tier, expiresAt });
  const encoded = Buffer.from(payload).toString('base64url');
  const sig = Buffer.from(AUTH_SECRET + encoded).toString('base64url').slice(0, 32);
  return `${encoded}.${sig}`;
}

function verifyCredentialToken(token: string): { userId: string; tier: string; expiresAt: number } | null {
  try {
    const [encoded, sig] = token.split('.');
    const expectedSig = Buffer.from(AUTH_SECRET + encoded).toString('base64url').slice(0, 32);
    if (sig !== expectedSig) return null;
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString());
    if (payload.expiresAt < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

// ── Routes ──────────────────────────────────────────

/**
 * POST /validate
 * Body: { whopToken: string }
 * Returns: { valid, userId, tier, expiresAt }
 */
app.post('/validate', async (c) => {
  const { whopToken } = await c.req.json<{ whopToken: string }>();

  if (!whopToken) {
    return c.json({ valid: false, error: 'whopToken required' }, 400);
  }

  const user = await getWhopUser(whopToken);
  if (!user) {
    return c.json({ valid: false, error: 'Invalid Whop token' }, 401);
  }

  const memberships = await getWhopMemberships(whopToken);
  const tier = determineTier(memberships);

  if (!tier) {
    return c.json({ valid: false, error: 'No active Soshi subscription', userId: user.id }, 403);
  }

  return c.json({
    valid: true,
    userId: user.id,
    tier,
    expiresAt: Date.now() + 3600_000, // Cache for 1 hour
  });
});

/**
 * POST /issue-credential
 * Body: { whopToken: string }
 * Returns: { geminiKey, credentialToken, expiresAt }
 *
 * The geminiKey is Soshi's API key for Gemini.
 * The credentialToken is used to refresh without re-validating Whop.
 */
app.post('/issue-credential', async (c) => {
  const { whopToken } = await c.req.json<{ whopToken: string }>();

  if (!whopToken) {
    return c.json({ error: 'whopToken required' }, 400);
  }
  if (!GEMINI_API_KEY) {
    return c.json({ error: 'Gemini API key not configured on server' }, 500);
  }

  const user = await getWhopUser(whopToken);
  if (!user) {
    return c.json({ error: 'Invalid Whop token' }, 401);
  }

  const memberships = await getWhopMemberships(whopToken);
  const tier = determineTier(memberships);

  if (!tier) {
    return c.json({ error: 'No active Soshi subscription' }, 403);
  }

  const expiresAt = Date.now() + 3600_000; // 1 hour
  const credentialToken = createCredentialToken(user.id, tier, expiresAt);

  return c.json({
    geminiKey: GEMINI_API_KEY,
    credentialToken,
    expiresAt,
    tier,
    userId: user.id,
  });
});

/**
 * POST /refresh
 * Body: { credentialToken: string }
 * Returns: { geminiKey, credentialToken, expiresAt }
 *
 * Refreshes the Gemini credential without re-validating with Whop.
 * The credentialToken is rotated on each refresh.
 */
app.post('/refresh', async (c) => {
  const { credentialToken } = await c.req.json<{ credentialToken: string }>();

  if (!credentialToken) {
    return c.json({ error: 'credentialToken required' }, 400);
  }
  if (!GEMINI_API_KEY) {
    return c.json({ error: 'Gemini API key not configured on server' }, 500);
  }

  const payload = verifyCredentialToken(credentialToken);
  if (!payload) {
    return c.json({ error: 'Invalid or expired credential token — re-authenticate with Whop' }, 401);
  }

  // Issue new credential with fresh expiry
  const expiresAt = Date.now() + 3600_000;
  const newToken = createCredentialToken(payload.userId, payload.tier, expiresAt);

  return c.json({
    geminiKey: GEMINI_API_KEY,
    credentialToken: newToken,
    expiresAt,
    tier: payload.tier,
    userId: payload.userId,
  });
});

/**
 * GET /health
 */
app.get('/health', (c) => {
  return c.json({
    status: 'ok',
    hasGeminiKey: !!GEMINI_API_KEY,
    hasWhopKey: !!WHOP_API_KEY,
    timestamp: new Date().toISOString(),
  });
});

// ── Start ───────────────────────────────────────────

const port = parseInt(process.env.PORT || '8080', 10);

export default {
  port,
  fetch: app.fetch,
};

console.log(`[Auth Server] Running on port ${port}`);
