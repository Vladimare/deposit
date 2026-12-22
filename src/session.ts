import { Request, Response, NextFunction } from 'express';
import { getVaultGeneration } from './storage';

/** A session is valid only for the exact vault generation it was unlocked against. */
export function isCurrentSession(req: Request, generation = getVaultGeneration()): boolean {
  if (generation !== null && req.session.authenticated && req.session.encryptionKey &&
      req.session.vaultGeneration === generation) return true;
  // Preserve the anonymous CSRF session, but discard stale credentials.
  delete req.session.authenticated;
  delete req.session.encryptionKey;
  delete req.session.vaultGeneration;
  return false;
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!isCurrentSession(req)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  next();
}
