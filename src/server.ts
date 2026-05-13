import crypto from 'crypto';
import express, { Request, Response, NextFunction } from 'express';
import rateLimit from 'express-rate-limit';
import session from 'express-session';
import path from 'path';
import authRouter from './routes/auth';
import entriesRouter from './routes/entries';
import { isInitialized, initializeVault } from './storage';

declare module 'express-session' {
  interface SessionData {
    authenticated: boolean;
    encryptionKey: string;
    csrfToken: string;
  }
}

const app = express();
const port = parseInt(process.env.PORT ?? '3000', 10);

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

const sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret) {
  console.warn(
    'WARNING: SESSION_SECRET env var not set. Using an insecure default. ' +
      'Set SESSION_SECRET to a long random string in production.',
  );
}

app.use(
  session({
    secret: sessionSecret ?? 'deposit-dev-secret-change-in-production',
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: process.env.NODE_ENV === 'production',
      httpOnly: true,
      sameSite: 'strict',
      maxAge: 1000 * 60 * 60 * 8, // 8 hours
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
 * Attach a per-session CSRF token that the client must echo back in the
 * X-CSRF-Token header for every state-changing request.
 */
function ensureCsrfToken(req: Request, _res: Response, next: NextFunction): void {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  next();
}

function verifyCsrf(req: Request, res: Response, next: NextFunction): void {
  const METHOD_SAFE = ['GET', 'HEAD', 'OPTIONS'];
  if (METHOD_SAFE.includes(req.method)) { next(); return; }

  const token = req.headers['x-csrf-token'];
  if (!token || token !== req.session.csrfToken) {
    res.status(403).json({ error: 'Invalid CSRF token' });
    return;
  }
  next();
}

// ── Initialize vault from env var on first run ───────────────────────────────

const envPassword = process.env.MASTER_PASSWORD;
if (envPassword && !isInitialized()) {
  initializeVault(envPassword);
  console.log('Vault initialized with MASTER_PASSWORD environment variable.');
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

app.listen(port, () => {
  console.log(`Deposit password manager running on http://localhost:${port}`);
});
