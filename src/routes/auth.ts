import { Hono } from "hono";
import { z } from "zod";
import {
  loginWithGoogle,
  loginWithPassword,
  publicUser,
  registerWithPassword,
} from "../lib/auth.js";
import {
  buildGoogleAuthUrl,
  exchangeGoogleCode,
  getGoogleRedirectUri,
  isGoogleAuthConfigured,
  signOAuthState,
  verifyGoogleIdToken,
  verifyOAuthState,
} from "../lib/google-auth.js";
import { getApiBaseFromRequest, getOriginFromRequest } from "../lib/request-origin.js";
import { requireAuth } from "../middleware/auth.js";
import type { AppVariables } from "../types/hono.js";

const auth = new Hono<{ Variables: AppVariables }>();

const credentialsSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
});

auth.post("/signup", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, password } = credentialsSchema.parse(body);
  try {
    const { user, token } = await registerWithPassword(email, password);
    return c.json(
      {
        user: publicUser(user),
        token,
        message: "Đăng ký thành công",
      },
      201
    );
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "";
    if (msg === "EMAIL_EXISTS") {
      return c.json({ error: "Email đã được đăng ký — hãy đăng nhập" }, 409);
    }
    if (msg === "EMAIL_EXISTS_NO_PASSWORD") {
      return c.json(
        {
          error: "Email đã tồn tại — đăng nhập bằng Google hoặc thiết lập mật khẩu",
        },
        409
      );
    }
    if (msg.includes("Mật khẩu")) return c.json({ error: msg }, 400);
    throw e;
  }
});

auth.post("/login", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, password } = credentialsSchema.parse(body);
  try {
    const { user, token } = await loginWithPassword(email, password);
    return c.json({ user: publicUser(user), token });
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "";
    if (msg === "INVALID_CREDENTIALS") {
      return c.json({ error: "Email hoặc mật khẩu không đúng" }, 401);
    }
    if (msg === "USE_GOOGLE") {
      return c.json({ error: "Tài khoản này dùng đăng nhập Google" }, 400);
    }
    if (msg === "USE_API_KEY") {
      return c.json(
        {
          error: "Tài khoản chưa có mật khẩu — đăng nhập bằng Google",
        },
        400
      );
    }
    throw e;
  }
});

auth.get("/google", (c) => {
  if (!isGoogleAuthConfigured()) {
    return c.json(
      {
        error: "Google OAuth chưa cấu hình",
        hint: "Thêm GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET vào .env",
      },
      503
    );
  }
  const webOrigin = getOriginFromRequest(c.req);
  const apiBase = getApiBaseFromRequest(c.req);
  const redirectUri = getGoogleRedirectUri(apiBase);
  const state = signOAuthState(webOrigin);
  return c.redirect(buildGoogleAuthUrl(state, redirectUri));
});

auth.get("/google/callback", async (c) => {
  const webFallback = getOriginFromRequest(c.req);

  if (!isGoogleAuthConfigured()) {
    return c.redirect(`${webFallback}/login?error=google_not_configured`);
  }

  const code = c.req.query("code");
  const stateRaw = c.req.query("state");
  const oauthError = c.req.query("error");

  const state = stateRaw ? verifyOAuthState(stateRaw) : null;
  const webOrigin = state?.webOrigin ?? webFallback;

  if (oauthError || !code || !state) {
    return c.redirect(`${webOrigin}/login?error=google_denied`);
  }

  const apiBase = getApiBaseFromRequest(c.req);
  const redirectUri = getGoogleRedirectUri(apiBase);
  const profile = await exchangeGoogleCode(code, redirectUri);
  if (!profile) {
    return c.redirect(`${webOrigin}/login?error=google_failed`);
  }

  const { token } = await loginWithGoogle(profile);
  return c.redirect(`${webOrigin}/auth/callback?token=${encodeURIComponent(token)}`);
});

auth.post("/google", async (c) => {
  if (!isGoogleAuthConfigured()) {
    return c.json({ error: "Google OAuth chưa cấu hình" }, 503);
  }

  const body = await c.req.json().catch(() => ({}));
  const { credential } = z
    .object({ credential: z.string().min(10) })
    .parse(body);

  const profile = await verifyGoogleIdToken(credential);
  if (!profile) {
    return c.json({ error: "Google token không hợp lệ hoặc hết hạn" }, 401);
  }

  const { user, token, isNew } = await loginWithGoogle(profile);
  return c.json({
    user: publicUser(user),
    token,
    isNew,
  });
});

auth.get("/google/config", (c) => {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim() ?? "";
  return c.json({
    enabled: isGoogleAuthConfigured(),
    clientId: clientId || null,
  });
});

auth.get("/me", requireAuth, (c) => {
  const user = c.get("user");
  return c.json({ user: publicUser(user) });
});

export default auth;
