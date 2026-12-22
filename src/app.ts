import crypto from 'crypto';
import express, { Request, Response, NextFunction } from 'express';
import rateLimit from 'express-rate-limit';
import session from 'express-session';
import path from 'path';
import authRouter from './routes/auth';
import entriesRouter from './routes/entries';
import { isInitialized, initializeVault, VaultStorageError } from './storage';

declare module 'express-session' {
  interface SessionData {
    authenticated: boolean;
    encryptionKey: string;
    vaultGeneration: string;
    csrfToken: string;
  }
}

/** Session and CSRF cookie lifetime: 8 hours */
const SESSION_MAX_AGE_MS = 1000 * 60 * 60 * 8;

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

const sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret && process.env.NODE_ENV !== 'test') {
  console.warn(
    'WARNING: SESSION_SECRET env var not set. Using an insecure default. ' +
      'Set SESSION_SECRET to a long random string in production.',
  );
}

// Use COOKIE_SECURE=true only when the app is served over HTTPS.
// Setting NODE_ENV=production while running plain HTTP (e.g. in a local Docker
// container) would make cookies Secure-only, causing browsers to silently drop
// them and breaking session persistence.
const cookieSecure = process.env.COOKIE_SECURE === 'true';

app.use(
  session({
    secret: sessionSecret ?? 'deposit-dev-secret-change-in-production',
    resave: false,
    rolling: true,
    saveUninitialized: false,
    cookie: {
      secure: cookieSecure,
      httpOnly: true,
      sameSite: 'strict',
      maxAge: SESSION_MAX_AGE_MS,
    },
  }),
);

// ── Rate limiting ────────────────────────────────────────────────────────────

/** Strict limit for the login endpoint to prevent brute-force attacks. */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again later.' },
});

/** General API rate limit. */
const apiLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
});

// ── CSRF protection ──────────────────────────────────────────────────────────

/**
 * Parse a single cookie value from the Cookie request header.
 * Avoids the need for a cookie-parser dependency.
 */
function getCookieValue(cookieHeader: string | undefined, name: string): string | undefined {
  if (!cookieHeader) return undefined;
  const pair = cookieHeader.split(';').find((c) => c.trim().startsWith(`${name}=`));
  if (!pair) return undefined;
  return decodeURIComponent(pair.trim().slice(name.length + 1));
}

/**
 * Attach a per-session CSRF token and expose it as a readable (non-httpOnly)
 * "xsrf-token" cookie so the browser SPA can implement the double-submit
 * cookie pattern without relying on the session cookie being present.
 */
function ensureCsrfToken(req: Request, res: Response, next: NextFunction): void {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  // Set as a readable cookie for the double-submit CSRF pattern.
  // httpOnly: false so JavaScript can read it; SameSite=Strict still prevents
  // the cookie from being sent on cross-site requests.
  res.cookie('xsrf-token', req.session.csrfToken, {
    httpOnly: false,
    sameSite: 'strict',
    secure: cookieSecure,
    maxAge: SESSION_MAX_AGE_MS,
  });
  next();
}

/**
 * Double-submit cookie CSRF check: the client must echo the value of the
 * "xsrf-token" cookie back in the X-CSRF-Token request header.
 * This check does not depend on the session cookie being present, which
 * makes it robust against browsers that may not send HttpOnly cookies for
 * IP-based origins (e.g. 127.0.0.1 in some Chrome configurations).
 */
function verifyCsrf(req: Request, res: Response, next: NextFunction): void {
  const METHOD_SAFE = ['GET', 'HEAD', 'OPTIONS'];
  if (METHOD_SAFE.includes(req.method)) { next(); return; }

  const headerToken = req.headers['x-csrf-token'] as string | undefined;
  const cookieToken = getCookieValue(req.headers.cookie, 'xsrf-token');

  if (
    !headerToken ||
    !cookieToken ||
    headerToken.length !== cookieToken.length ||
    !crypto.timingSafeEqual(Buffer.from(headerToken), Buffer.from(cookieToken))
  ) {
    res.status(403).json({ error: 'Invalid CSRF token' });
    return;
  }
  next();
}

// ── Initialize vault from env var on first run ───────────────────────────────

const envPassword = process.env.MASTER_PASSWORD;
if (envPassword && !isInitialized()) {
  initializeVault(envPassword);
  if (process.env.NODE_ENV !== 'test') {
    console.log('Vault initialized with MASTER_PASSWORD environment variable.');
  }
}

// ── Routes ───────────────────────────────────────────────────────────────────

app.use('/api', apiLimiter);
app.use('/api', ensureCsrfToken);
app.use('/api', verifyCsrf);
app.use('/api/auth/login', loginLimiter);
app.use('/api/auth', authRouter);
app.use('/api/entries', entriesRouter);

app.use(express.static(path.join(__dirname, '..', 'public')));

// SPA fallback — serve index.html for any unmatched route
const spaLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
});
app.get('*', spaLimiter, (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

// Storage faults are reported without leaking vault content or filesystem paths.
app.use((error: unknown, _req: Request, res: Response, next: NextFunction) => {
  if (!(error instanceof VaultStorageError)) {
    next(error);
    return;
  }
  res.status(503).json({ error: 'Vault storage unavailable. Check server storage; keep the existing vault intact.' });
});

export default app;
