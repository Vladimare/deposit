import { Router, Request, Response, NextFunction } from 'express';
import {
  getEntries,
  addEntry,
  updateEntry,
  deleteEntry,
  EntryDecrypted,
} from '../storage';

const router = Router();

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.session.authenticated || !req.session.encryptionKey) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  next();
}

function getKey(req: Request): Buffer {
  return Buffer.from(req.session.encryptionKey!, 'hex');
}

// GET /api/entries — list all entries (decrypted)
router.get('/', requireAuth, (req: Request, res: Response) => {
  const entries = getEntries(getKey(req));
  res.json(entries);
});

// POST /api/entries — add a new entry
router.post('/', requireAuth, (req: Request, res: Response) => {
  const { name, url, login, password, notes } = req.body as Partial<EntryDecrypted>;
  if (!name || !password) {
    res.status(400).json({ error: 'Name and password are required' });
    return;
  }
  const id = addEntry(
    { name, url: url ?? '', login: login ?? '', password, notes: notes ?? '' },
    getKey(req),
  );
  res.status(201).json({ id });
});

// PUT /api/entries/:id — update an entry
router.put('/:id', requireAuth, (req: Request, res: Response) => {
  const { id } = req.params;
  const fields = req.body as Partial<Omit<EntryDecrypted, 'id'>>;
  const updated = updateEntry(id, fields, getKey(req));
  if (!updated) {
    res.status(404).json({ error: 'Entry not found' });
    return;
  }
  res.json({ success: true });
});

// DELETE /api/entries/:id — delete an entry
router.delete('/:id', requireAuth, (req: Request, res: Response) => {
  const deleted = deleteEntry(req.params.id);
  if (!deleted) {
    res.status(404).json({ error: 'Entry not found' });
    return;
  }
  res.json({ success: true });
});

export default router;
