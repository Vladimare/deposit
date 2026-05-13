import { Router, Request, Response } from 'express';
import {
  isInitialized,
  initializeVault,
  verifyPassword,
  getDerivedKey,
} from '../storage';

const router = Router();

router.get('/status', (_req: Request, res: Response) => {
  res.json({
    initialized: isInitialized(),
    authenticated: !!_req.session.authenticated,
    csrfToken: _req.session.csrfToken,
  });
});

router.post('/login', (req: Request, res: Response) => {
  const { password } = req.body as { password?: string };
  if (!password) {
    res.status(400).json({ error: 'Password is required' });
    return;
  }

  if (!isInitialized()) {
    // First run: use this password to initialize the vault
    initializeVault(password);
  }

  if (!verifyPassword(password)) {
    res.status(401).json({ error: 'Invalid password' });
    return;
  }

  const encryptionKey = getDerivedKey(password).toString('hex');
  // Preserve the CSRF token so the browser's existing xsrf-token cookie
  // stays valid after the session is regenerated.
  const csrfToken = req.session.csrfToken;

  // Regenerate the session on every successful login.  This prevents session
  // fixation attacks AND guarantees the login response sends
  // Set-Cookie: connect.sid=<new-id> so the browser's session cookie is
  // updated to point at the newly authenticated session.  Without this, some
  // browsers may not send the pre-login connect.sid on the very next request.
  req.session.regenerate((regenErr) => {
    if (regenErr) {
      res.status(500).json({ error: 'Failed to create session' });
      return;
    }
    req.session.authenticated = true;
    req.session.encryptionKey = encryptionKey;
    req.session.csrfToken = csrfToken;
    req.session.save((saveErr) => {
      if (saveErr) {
        res.status(500).json({ error: 'Failed to persist session' });
        return;
      }
      res.json({ success: true });
    });
  });
});

router.post('/logout', (req: Request, res: Response) => {
  req.session.destroy(() => {
    res.json({ success: true });
  });
});

export default router;
