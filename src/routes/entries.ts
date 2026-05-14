import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import {
  getEntries,
  addEntry,
  updateEntry,
  deleteEntry,
  EntryDecrypted,
} from '../storage';

const router = Router();

const GENERATOR_SETS = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}<>?/|~',
};
const MIN_PASSWORD_LENGTH = 4;
const MAX_PASSWORD_LENGTH = 128;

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

function normalizeForKey(value: string): string {
  return value.trim().toLowerCase();
}

function toCsvRow(values: string[]): string {
  return values
    .map((value) => {
      if (!value) return '';
      const escaped = value.replace(/"/g, '""');
      return /[",\n\r]/.test(escaped) ? `"${escaped}"` : escaped;
    })
    .join(',');
}

function parseCsv(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let i = 0;
  let inQuotes = false;
  let line = 1;
  let col = 1;

  while (i < csvText.length) {
    const char = csvText[i];
    const next = csvText[i + 1];

    if (inQuotes) {
      if (char === '"' && next === '"') {
        field += '"';
        i += 2;
        col += 2;
        continue;
      }
      if (char === '"') {
        inQuotes = false;
        i += 1;
        col += 1;
        continue;
      }
      field += char;
      i += 1;
      col += 1;
      continue;
    }

    if (char === '"') {
      inQuotes = true;
      i += 1;
      col += 1;
      continue;
    }

    if (char === ',') {
      row.push(field);
      field = '';
      i += 1;
      col += 1;
      continue;
    }

    if (char === '\n' || char === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      if (char === '\r' && next === '\n') i += 2;
      else i += 1;
      line += 1;
      col = 1;
      continue;
    }

    field += char;
    i += 1;
    col += 1;
  }

  if (inQuotes) throw new Error(`Unclosed quoted field detected at line ${line}, column ${col}`);
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((v) => v.trim() !== ''));
}

function getHeaderIndex(header: string[], aliases: string[]): number {
  const normalized = header.map((h) => normalizeForKey(h));
  for (const alias of aliases) {
    const idx = normalized.indexOf(normalizeForKey(alias));
    if (idx !== -1) return idx;
  }
  return -1;
}

function detectDuplicates(entries: EntryDecrypted[]): {
  duplicateEntries: Set<string>;
  duplicatePasswords: Set<string>;
} {
  const entryCounts = new Map<string, number>();
  const passwordCounts = new Map<string, number>();

  entries.forEach((entry) => {
    const entryKey = [
      normalizeForKey(entry.name),
      normalizeForKey(entry.url),
      normalizeForKey(entry.login),
    ].join('|');
    entryCounts.set(entryKey, (entryCounts.get(entryKey) ?? 0) + 1);
    if (entry.password) {
      passwordCounts.set(entry.password, (passwordCounts.get(entry.password) ?? 0) + 1);
    }
  });

  const duplicateEntries = new Set<string>();
  const duplicatePasswords = new Set<string>();

  entries.forEach((entry) => {
    const entryKey = [
      normalizeForKey(entry.name),
      normalizeForKey(entry.url),
      normalizeForKey(entry.login),
    ].join('|');
    if ((entryCounts.get(entryKey) ?? 0) > 1) duplicateEntries.add(entry.id);
    if (entry.password && (passwordCounts.get(entry.password) ?? 0) > 1) duplicatePasswords.add(entry.id);
  });

  return { duplicateEntries, duplicatePasswords };
}

// GET /api/entries — list all entries (decrypted)
router.get('/', requireAuth, (req: Request, res: Response) => {
  const entries = getEntries(getKey(req));
  const { duplicateEntries, duplicatePasswords } = detectDuplicates(entries);
  res.json(
    entries.map((entry) => {
      const alerts: string[] = [];
      if (duplicateEntries.has(entry.id)) alerts.push('Duplicate entry details');
      if (duplicatePasswords.has(entry.id)) alerts.push('Duplicate password');
      return {
        ...entry,
        duplicateAlert: alerts.length > 0 ? '⚠' : '',
        duplicateHint: alerts.join('; '),
      };
    }),
  );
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

// GET /api/entries/export — export entries to CSV
router.get('/export', requireAuth, (req: Request, res: Response) => {
  const formatParam = req.query.format;
  const format = (typeof formatParam === 'string' ? formatParam : 'generic').toLowerCase();
  const entries = getEntries(getKey(req));

  if (format === 'bitwarden') {
    const header = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp';
    const rows = entries.map((entry) =>
      toCsvRow(['', '0', 'login', entry.name, entry.notes, '', '0', entry.url, entry.login, entry.password, '']),
    );
    const body = [header, ...rows].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="deposit-bitwarden.csv"');
    res.send(body);
    return;
  }

  if (format === 'apple') {
    const header = 'Title,URL,Username,Password,Notes,OTPAuth';
    const rows = entries.map((entry) =>
      toCsvRow([entry.name, entry.url, entry.login, entry.password, entry.notes, '']),
    );
    const body = [header, ...rows].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="deposit-apple.csv"');
    res.send(body);
    return;
  }

  const header = 'name,url,username,password,notes';
  const rows = entries.map((entry) =>
    toCsvRow([entry.name, entry.url, entry.login, entry.password, entry.notes]),
  );
  const body = [header, ...rows].join('\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="deposit-export.csv"');
  res.send(body);
});

// POST /api/entries/import — import CSV exported by popular password managers
router.post('/import', requireAuth, (req: Request, res: Response) => {
  const { data } = req.body as { data?: string };
  if (!data || typeof data !== 'string') {
    res.status(400).json({ error: 'CSV data is required' });
    return;
  }

  let rows: string[][];
  try {
    rows = parseCsv(data);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Invalid CSV format';
    res.status(400).json({ error: message });
    return;
  }

  if (rows.length < 2) {
    res.status(400).json({ error: 'CSV must include header and at least one row' });
    return;
  }

  const header = rows[0];
  const nameIdx = getHeaderIndex(header, ['name', 'title']);
  const urlIdx = getHeaderIndex(header, ['url', 'login_uri']);
  const loginIdx = getHeaderIndex(header, ['username', 'login', 'login_username', 'email']);
  const passwordIdx = getHeaderIndex(header, ['password', 'login_password']);
  const notesIdx = getHeaderIndex(header, ['notes']);

  if (nameIdx === -1 || passwordIdx === -1) {
    res.status(400).json({ error: 'CSV must include name/title and password columns' });
    return;
  }

  let imported = 0;
  rows.slice(1).forEach((row) => {
    const name = (row[nameIdx] ?? '').trim();
    const password = row[passwordIdx] ?? '';
    if (!name || !password) return;

    addEntry(
      {
        name,
        url: urlIdx >= 0 ? (row[urlIdx] ?? '').trim() : '',
        login: loginIdx >= 0 ? (row[loginIdx] ?? '').trim() : '',
        password,
        notes: notesIdx >= 0 ? (row[notesIdx] ?? '').trim() : '',
      },
      getKey(req),
    );
    imported += 1;
  });

  res.status(201).json({ imported });
});

// POST /api/entries/generate-password — secure customizable generator
router.post('/generate-password', requireAuth, (req: Request, res: Response) => {
  const payload = (typeof req.body === 'object' && req.body !== null && !Array.isArray(req.body))
    ? req.body as Record<string, unknown>
    : {};
  const lengthRaw = payload.length;
  const lowercaseRaw = payload.lowercase;
  const uppercaseRaw = payload.uppercase;
  const numbersRaw = payload.numbers;
  const symbolsRaw = payload.symbols;

  const length = typeof lengthRaw === 'number' || typeof lengthRaw === 'string'
    ? Number(lengthRaw)
    : 20;
  const lowercase = typeof lowercaseRaw === 'boolean' ? lowercaseRaw : true;
  const uppercase = typeof uppercaseRaw === 'boolean' ? uppercaseRaw : true;
  const numbers = typeof numbersRaw === 'boolean' ? numbersRaw : true;
  const symbols = typeof symbolsRaw === 'boolean' ? symbolsRaw : true;

  const clampedLength = Math.max(MIN_PASSWORD_LENGTH, Math.min(MAX_PASSWORD_LENGTH, Number(length)));
  const enabledSets = [
    lowercase ? GENERATOR_SETS.lowercase : '',
    uppercase ? GENERATOR_SETS.uppercase : '',
    numbers ? GENERATOR_SETS.numbers : '',
    symbols ? GENERATOR_SETS.symbols : '',
  ].filter(Boolean);

  if (enabledSets.length === 0) {
    res.status(400).json({ error: 'At least one character set must be enabled' });
    return;
  }

  const requiredChars = enabledSets.map((set) => set[crypto.randomInt(set.length)]);
  const allChars = enabledSets.join('');
  while (requiredChars.length < clampedLength) {
    requiredChars.push(allChars[crypto.randomInt(allChars.length)]);
  }

  for (let i = requiredChars.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(i + 1);
    const tmp = requiredChars[i];
    requiredChars[i] = requiredChars[j];
    requiredChars[j] = tmp;
  }

  res.json({ password: requiredChars.join('') });
});

export default router;
