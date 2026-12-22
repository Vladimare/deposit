import { Router, Request, Response } from 'express';
import {
  isInitialized,
  initializeVault,
  verifyPassword,
  getDerivedKey,
  changeMasterPassword,
  getVaultGeneration,
  VaultStorageError,
} from '../storage';
import { isCurrentSession, requireAuth } from '../session';

const router = Router();

router.get('/status', (req: Request, res: Response) => {
  const generation = getVaultGeneration();
  res.json({
    initialized: generation !== null,
    authenticated: isCurrentSession(req, generation),
    csrfToken: req.session.csrfToken,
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

  // Update the existing session in-place rather than regenerating it.
  // Regenerating creates a new session ID and requires the browser to commit
  // a new Set-Cookie header before the next request — a race that Chrome
  // loses when fetch() and the next API call happen in rapid succession.
  // The existing connect.sid cookie is already in the browser's jar, so
  // keeping the same session ID means subsequent requests are authenticated
  // without any cookie timing dependency.
  req.session.authenticated = true;
  req.session.encryptionKey = getDerivedKey(password).toString('hex');
  req.session.vaultGeneration = getVaultGeneration()!;
  req.session.save((saveErr) => {
    if (saveErr) {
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

router.post('/change-password', requireAuth, (req: Request, res: Response) => {
  const { currentPassword, newPassword } = req.body as {
    currentPassword?: string;
    newPassword?: string;
  };

  if (!currentPassword || !newPassword) {
    res.status(400).json({ error: 'Current and new passwords are required' });
    return;
  }

  try {
    if (!changeMasterPassword(currentPassword, newPassword)) {
      res.status(401).json({ error: 'Invalid current password' });
      return;
    }
  } catch (error) {
    if (error instanceof VaultStorageError) throw error;
    res.status(500).json({ error: 'Failed to change master password' });
    return;
  }

  req.session.encryptionKey = getDerivedKey(newPassword).toString('hex');
  req.session.vaultGeneration = getVaultGeneration()!;
  req.session.save((saveErr) => {
    if (saveErr) {
      res.status(500).json({ error: 'Failed to persist session' });
      return;
    }
    res.json({ success: true });
  });
});

export default router;
