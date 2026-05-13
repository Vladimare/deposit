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

  req.session.authenticated = true;
  req.session.encryptionKey = getDerivedKey(password).toString('hex');
  // Explicitly save the session before responding so the authenticated state is
  // guaranteed to be in the store before the client makes its next request.
  req.session.save((err) => {
    if (err) {
      res.status(500).json({ error: 'Failed to persist session' });
      return;
    }
    res.json({ success: true });
  });
});

router.post('/logout', (req: Request, res: Response) => {
  req.session.destroy(() => {
    res.json({ success: true });
  });
});

export default router;
