import { createHmac, randomBytes, timingSafeEqual } from "crypto";

export type GoogleProfile = {
  sub: string;
  email: string;
  name?: string;
  picture?: string;
  emailVerified: boolean;
};

export function isGoogleAuthConfigured(): boolean {
  return Boolean(
    process.env.GOOGLE_CLIENT_ID?.trim() && process.env.GOOGLE_CLIENT_SECRET?.trim()
  );
}

export function getApiBaseUrl(): string {
  return (process.env.API_URL ?? "http://localhost:3000").replace(/\/$/, "");
}

export function getWebOrigin(): string {
  return (process.env.WEB_ORIGIN ?? "http://localhost:5173").replace(/\/$/, "");
}

export function getGoogleRedirectUri(apiBase?: string): string {
  const base = (apiBase ?? getApiBaseUrl()).replace(/\/$/, "");
  return `${base}/api/v1/auth/google/callback`;
}

function oauthStateSecret(): string {
  return process.env.AUTH_SECRET ?? "dev-secret";
}

export function signOAuthState(webOrigin: string): string {
  const nonce = randomBytes(16).toString("hex");
  const exp = String(Math.floor(Date.now() / 1000) + 600);
  const originEnc = Buffer.from(webOrigin).toString("base64url");
  const sig = createHmac("sha256", oauthStateSecret())
    .update(`${nonce}.${exp}.${originEnc}`)
    .digest("hex");
  return `${nonce}.${exp}.${originEnc}.${sig}`;
}

export function verifyOAuthState(state: string): { webOrigin: string } | null {
  const parts = state.split(".");
  if (parts.length !== 4) return null;
  const [nonce, exp, originEnc, sig] = parts;
  const expected = createHmac("sha256", oauthStateSecret())
    .update(`${nonce}.${exp}.${originEnc}`)
    .digest("hex");
  try {
    if (sig.length !== expected.length) return null;
    if (!timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  } catch {
    return null;
  }
  if (Number(exp) < Math.floor(Date.now() / 1000)) return null;
  try {
    const webOrigin = Buffer.from(originEnc, "base64url").toString("utf8");
    return { webOrigin };
  } catch {
    return null;
  }
}

export async function verifyGoogleIdToken(
  idToken: string
): Promise<GoogleProfile | null> {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
  if (!clientId) return null;

  const res = await fetch(
    `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`
  );
  if (!res.ok) return null;

  const data = (await res.json()) as Record<string, string>;
  if (data.aud !== clientId) return null;
  if (data.exp && Number(data.exp) * 1000 < Date.now()) return null;
  if (!data.email) return null;

  const verified = String(data.email_verified) === "true";
  if (!verified) return null;

  return {
    sub: data.sub,
    email: data.email.toLowerCase(),
    name: data.name,
    picture: data.picture,
    emailVerified: true,
  };
}

export async function exchangeGoogleCode(
  code: string,
  redirectUri: string
): Promise<GoogleProfile | null> {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) return null;

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
    }),
  });

  if (!tokenRes.ok) return null;
  const tokens = (await tokenRes.json()) as { id_token?: string };
  if (!tokens.id_token) return null;
  return verifyGoogleIdToken(tokens.id_token);
}

export function buildGoogleAuthUrl(state: string, redirectUri: string): string {
  const clientId = process.env.GOOGLE_CLIENT_ID!.trim();
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state,
    access_type: "online",
    prompt: "select_account",
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${params}`;
}
