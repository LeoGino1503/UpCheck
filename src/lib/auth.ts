import { createHash, randomBytes } from "crypto";
import { nanoid } from "nanoid";
import { eq } from "drizzle-orm";
import { db } from "../db/index.js";
import { users } from "../db/schema.js";
import type { User } from "../db/schema.js";
import type { GoogleProfile } from "./google-auth.js";
import { signSessionToken } from "./session.js";
import { hashPassword, validatePassword, verifyPassword } from "./password.js";

export function hashApiKey(key: string): string {
  const secret = process.env.AUTH_SECRET ?? "dev-secret";
  return createHash("sha256").update(`${secret}:${key}`).digest("hex");
}

export function generateApiKey(): string {
  return `upc_${randomBytes(24).toString("base64url")}`;
}

export async function getUserByApiKey(apiKey: string): Promise<User | null> {
  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.apiKeyHash, hashApiKey(apiKey)))
    .limit(1);
  return user ?? null;
}

export async function getUserById(userId: string): Promise<User | null> {
  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.id, userId))
    .limit(1);
  return user ?? null;
}

export type GoogleLoginResult = {
  user: User;
  token: string;
  isNew: boolean;
};

export async function loginWithGoogle(
  profile: GoogleProfile
): Promise<GoogleLoginResult> {
  let [user] = await db
    .select()
    .from(users)
    .where(eq(users.googleId, profile.sub))
    .limit(1);

  if (!user) {
    [user] = await db
      .select()
      .from(users)
      .where(eq(users.email, profile.email))
      .limit(1);

    if (user) {
      await db
        .update(users)
        .set({
          googleId: profile.sub,
          name: profile.name ?? user.name,
          avatarUrl: profile.picture ?? user.avatarUrl,
        })
        .where(eq(users.id, user.id));
      [user] = await db.select().from(users).where(eq(users.id, user.id)).limit(1);
      return {
        user: user!,
        token: signSessionToken(user!.id),
        isNew: false,
      };
    }

    const apiKey = generateApiKey();
    [user] = await db
      .insert(users)
      .values({
        id: nanoid(),
        email: profile.email,
        apiKeyHash: hashApiKey(apiKey),
        googleId: profile.sub,
        name: profile.name,
        avatarUrl: profile.picture,
        plan: "free",
      })
      .returning();

    return {
      user: user!,
      token: signSessionToken(user!.id),
      isNew: true,
    };
  }

  await db
    .update(users)
    .set({
      name: profile.name ?? user.name,
      avatarUrl: profile.picture ?? user.avatarUrl,
    })
    .where(eq(users.id, user.id));

  return {
    user,
    token: signSessionToken(user.id),
    isNew: false,
  };
}

export async function getUserByEmail(email: string): Promise<User | null> {
  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.email, email.toLowerCase().trim()))
    .limit(1);
  return user ?? null;
}

export async function registerWithPassword(
  email: string,
  password: string
): Promise<{ user: User; token: string }> {
  const err = validatePassword(password);
  if (err) throw new Error(err);

  const normalized = email.toLowerCase().trim();
  const existing = await getUserByEmail(normalized);
  if (existing) {
    if (existing.passwordHash) throw new Error("EMAIL_EXISTS");
    throw new Error("EMAIL_EXISTS_NO_PASSWORD");
  }

  const apiKey = generateApiKey();
  const [user] = await db
    .insert(users)
    .values({
      id: nanoid(),
      email: normalized,
      apiKeyHash: hashApiKey(apiKey),
      passwordHash: hashPassword(password),
      plan: "free",
    })
    .returning();

  return { user, token: signSessionToken(user.id) };
}

export async function loginWithPassword(
  email: string,
  password: string
): Promise<{ user: User; token: string }> {
  const user = await getUserByEmail(email);
  if (!user) throw new Error("INVALID_CREDENTIALS");
  if (!user.passwordHash) {
    if (user.googleId) throw new Error("USE_GOOGLE");
    throw new Error("USE_API_KEY");
  }
  if (!verifyPassword(password, user.passwordHash)) {
    throw new Error("INVALID_CREDENTIALS");
  }
  return { user, token: signSessionToken(user.id) };
}

export function publicUser(user: User) {
  return {
    id: user.id,
    email: user.email,
    plan: user.plan,
    name: user.name ?? null,
    avatarUrl: user.avatarUrl ?? null,
    hasGoogle: Boolean(user.googleId),
    hasPassword: Boolean(user.passwordHash),
  };
}
