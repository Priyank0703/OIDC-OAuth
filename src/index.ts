import crypto from "node:crypto";
import { readFile } from "node:fs/promises";
import express from "express";
import path from "node:path";
import { and, eq, gt, sql } from "drizzle-orm";
import JWT from "jsonwebtoken";
import jose from "node-jose";
import { db } from "./db";
import { applicationsTable, usersTable } from "./db/schema";
import { PRIVATE_KEY, PUBLIC_KEY } from "./utils/cert";
import type { JWTClaims } from "./utils/user-token";

const app = express();
const PORT = process.env.PORT ?? 8000;
const registrationUrl = new URL("/admin-register", `http://localhost:${PORT}`).href;
const registrationLink = `Register your application at <a href="/admin-register">${registrationUrl}</a>.`;

app.use(express.json());

app.get("/", (req, res) => res.json({ message: "Hello from Auth Server" }));

app.get("/health", (req, res) =>
  res.json({ message: "Server is healthy", healthy: true }),
);

app.get("/admin-register", (_, res) => {
  return res.sendFile(path.resolve("public", "admin-register.html"));
});

app.post("/admin-register", async (req, res) => {
  const { applicationName, applicationDomain, redirectUrl } = req.body ?? {};
  const fields = [applicationName, applicationDomain, redirectUrl];
  if (fields.some((value) => typeof value !== "string" || !value.trim())) {
    return res.status(400).json({ message: "All three fields are required." });
  }

  const clientId = crypto.randomUUID();
  const clientSecret = crypto.randomBytes(32).toString("base64url");

  try {
    await db.insert(applicationsTable).values({
      applicationName: applicationName.trim(),
      applicationDomain: applicationDomain.trim(),
      redirectUrl: redirectUrl.trim(),
      clientId,
      clientSecret,
    });
  } catch {
    return res
      .status(500)
      .json({ message: "Could not register the application." });
  }

  res.set("Cache-Control", "no-store");
  return res
    .status(201)
    .json({ client_id: clientId, client_secret: clientSecret });
});

// OIDC Endpoints
app.get("/.well-known/openid-configuration", (req, res) => {
  const ISSUER = `http://localhost:${PORT}`;
  return res.json({
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/o/authenticate`,
    userinfo_endpoint: `${ISSUER}/o/userinfo`,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,
    token_endpoint: `${ISSUER}/o/tokeninfo`,
  });
});

app.post("/o/tokeninfo", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { short_code, client_secret } = req.body ?? {};
  if (typeof short_code !== "string" || !short_code ||
      typeof client_secret !== "string" || !client_secret) {
    return res.status(400).json({ error: "invalid_request" });
  }

  const [application] = await db
    .select({ clientId: applicationsTable.clientId })
    .from(applicationsTable)
    .where(eq(applicationsTable.clientSecret, client_secret))
    .limit(1);
  if (!application) {
    return res.status(401).json({
      error: "invalid_client",
      error_description: `Check your client secret. If your application is unregistered, register at ${registrationUrl}.`,
    });
  }

  // Verify the issuing client, then match the complete, unchanged code.
  if (!short_code.startsWith(application.clientId + ".")) {
    return res.status(400).json({ error: "invalid_grant" });
  }

  // Consume the code atomically so only one concurrent exchange can succeed.
  const [user] = await db
    .update(usersTable)
    .set({ shortCode: null, shortCodeExpiresAt: null })
    .where(and(
      eq(usersTable.shortCode, short_code),
      gt(usersTable.shortCodeExpiresAt, sql`clock_timestamp()`),
    ))
    .returning();
  if (!user) {
    return res.status(400).json({ error: "invalid_grant" });
  }

  const ISSUER = `http://localhost:${PORT}`;
  const now = Math.floor(Date.now() / 1000);

  const claims: JWTClaims = {
    token_use: "access",
    iss: ISSUER,
    sub: user.id,
    email: user.email,
    email_verified: String(user.emailVerified),
    exp: now + 3600,
    given_name: user.firstName ?? "",
    family_name: user.lastName ?? undefined,
    name: [user.firstName, user.lastName].filter(Boolean).join(" "),
    picture: user.profileImageURL ?? undefined,
  };

  const options = { algorithm: "RS256" as const, audience: application.clientId };
  const access_token = JWT.sign(claims, PRIVATE_KEY, options);
  const refresh_token = JWT.sign(
    { iss: ISSUER, sub: user.id, token_use: "refresh" },
    PRIVATE_KEY,
    { ...options, expiresIn: "7d", jwtid: crypto.randomUUID() },
  );

  return res.json({ access_token, refresh_token, token_type: "Bearer", expires_in: 3600 });
});

app.get("/.well-known/jwks.json", async (_, res) => {
  const key = await jose.JWK.asKey(PUBLIC_KEY, "pem");
  return res.json({ keys: [key.toJSON()] });
});

function authPage(
  file: "authenticate.html" | "signup.html",
): express.RequestHandler {
  return async (req, res) => {
    const clientId = req.query.client_id;
    res.set("Cache-Control", "no-store");
    if (typeof clientId !== "string" || !clientId.trim()) {
      return res.status(400).send(`Missing or invalid client_id. ${registrationLink}`);
    }

    const [application] = await db
      .select({ name: applicationsTable.applicationName })
      .from(applicationsTable)
      .where(eq(applicationsTable.clientId, clientId))
      .limit(1);

    if (!application) {
      return res.status(404).send(`Application not registered. ${registrationLink}`);
    }

    const html = await readFile(path.resolve("public", file), "utf8");
    const name = application.name
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
    return res.send(html.replace("{{applicationName}}", () => name));
  };
}

app.get(
  ["/o/authenticate", "/authenticate.html"],
  authPage("authenticate.html"),
);
app.get(["/signup.html", "/o/authenticate/sign-up"], authPage("signup.html"));

app.use(express.static(path.resolve("public")));

app.post("/o/authenticate/sign-in", async (req, res) => {
  const { email, password, client_id } = req.body ?? {};
  if (typeof client_id !== "string" || !client_id) {
    return res.status(400).json({
      message: `client_id is required. Register your application at ${registrationUrl}.`,
    });
  }

  if (!email || !password) {
    res.status(400).json({ message: "Email and password are required." });
    return;
  }

  const [user] = await db
    .select()
    .from(usersTable)
    .where(eq(usersTable.email, email))
    .limit(1);

  if (!user || !user.password || !user.salt) {
    res.status(401).json({ message: "Invalid email or password." });
    return;
  }

  const hash = crypto
    .createHash("sha256")
    .update(password + user.salt)
    .digest("hex");

  if (hash !== user.password) {
    res.status(401).json({ message: "Invalid email or password." });
    return;
  }

  const [application] = await db
    .select({ redirectUrl: applicationsTable.redirectUrl })
    .from(applicationsTable)
    .where(eq(applicationsTable.clientId, client_id))
    .limit(1);

  if (!application) {
    return res.status(400).json({
      message: `Application not registered. Register your application at ${registrationUrl}.`,
    });
  }
  if (!URL.canParse(application.redirectUrl)) {
    return res.status(400).json({ message: "Invalid redirect URL." });
  }
  const redirect = new URL(application.redirectUrl);
  if (!["http:", "https:"].includes(redirect.protocol)) {
    return res.status(400).json({ message: "Invalid redirect protocol." });
  }

  const shortCode = client_id + "." + crypto.randomBytes(24).toString("base64url");
  await db.update(usersTable).set({
    shortCode,
    shortCodeExpiresAt: sql`clock_timestamp() + interval '2 minutes'`,
  }).where(eq(usersTable.id, user.id));

  redirect.searchParams.set("short_code", shortCode);
  res.set("Cache-Control", "no-store");
  return res.json({ short_code: shortCode, redirect: redirect.href });
});

app.post("/o/authenticate/sign-up", async (req, res) => {
  const { firstName, lastName, email, password } = req.body;

  if (!email || !password || !firstName) {
    res
      .status(400)
      .json({ message: "First name, email, and password are required." });
    return;
  }

  const [existing] = await db
    .select({ id: usersTable.id })
    .from(usersTable)
    .where(eq(usersTable.email, email))
    .limit(1);

  if (existing) {
    res
      .status(409)
      .json({ message: "An account with this email already exists." });
    return;
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto
    .createHash("sha256")
    .update(password + salt)
    .digest("hex");

  await db.insert(usersTable).values({
    firstName,
    lastName: lastName ?? null,
    email,
    password: hash,
    salt,
  });

  res.status(201).json({ ok: true });
});

app.get("/o/userinfo", async (req, res) => {
  const authHeader = req.headers.authorization;

  if (!authHeader?.startsWith("Bearer ")) {
    res
      .status(401)
      .json({ message: "Missing or invalid Authorization header." });
    return;
  }

  const token = authHeader.slice(7);

  let claims: JWTClaims;
  try {
    claims = JWT.verify(token, PUBLIC_KEY, {
      algorithms: ["RS256"],
    }) as JWTClaims;
    if (claims.token_use !== "access") {
      return res.status(401).json({ message: "Access token required." });
    }
  } catch {
    res.status(401).json({ message: "Invalid or expired token." });
    return;
  }

  const [user] = await db
    .select()
    .from(usersTable)
    .where(eq(usersTable.id, claims.sub))
    .limit(1);

  if (!user) {
    res.status(404).json({ message: "User not found." });
    return;
  }

  res.json({
    sub: user.id,
    email: user.email,
    email_verified: user.emailVerified,
    given_name: user.firstName,
    family_name: user.lastName,
    name: [user.firstName, user.lastName].filter(Boolean).join(" "),
    picture: user.profileImageURL,
  });
});

// Drizzle error messages can contain credentials and other query parameters.
const handleError: express.ErrorRequestHandler = (err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  console.error(req.method, req.path, err.cause?.code ?? err.name);
  res.status(status).json({
    message: status === 500 ? "Internal server error." : "Invalid request.",
  });
};
app.use(handleError);

app.listen(PORT, () => {
  console.log(`AuthServer is running on PORT ${PORT}`);
});
