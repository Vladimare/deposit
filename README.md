# Deposit — Personal Password Manager

A lightweight, self-hosted web-based password manager written in TypeScript. Designed to run in a container on a VPS or any cloud environment.

## Features

- **Password-only authentication** — no username required; one master password protects the vault
- **AES-256-GCM encryption** — all passwords and notes are encrypted at rest using AES-256-GCM; only decrypted in-memory after authentication
- **File-based storage** — no database needed; the vault is a single JSON file
- **Clean web UI** — modern single-page app; works in any browser
- **Mobile-friendly controls** — compact hamburger header menu and swipe-left delete action for entries on touch devices
- **Copy to clipboard** — one-click copy for login and password
- **Full CRUD** — add, view, edit, and delete password entries
- **Custom password generator** — choose length and character sets (upper/lower/numbers/symbols)
- **Master password rotation** — change your master password from the app header while keeping stored entries accessible
- **Import / export CSV** — supports Apple Passwords, Bitwarden, and generic CSV formats
- **Duplicate alerts** — duplicate entries/passwords are highlighted with ⚠ and a hint
- **Search** — instant client-side filtering by name, URL, login, or notes
- **Container-ready** — Dockerfile and docker-compose included

## Quick Start (Docker)

```bash
# 1. Clone
git clone https://github.com/Vladimare/deposit.git
cd deposit

# 2. Edit docker-compose.yml and set SESSION_SECRET to a long random string.
#    Optionally set MASTER_PASSWORD to pre-initialize the vault.

# 3. Run
docker compose up -d

# 4. Open http://localhost:3000 in your browser.
#    On first visit, the password you enter becomes your master password.
```

## Quick Start (Node.js)

```bash
npm install
npm run build
SESSION_SECRET=change-me MASTER_PASSWORD=your-password npm start
```

Open `http://localhost:3000` in your browser.

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `SESSION_SECRET` | **Yes** (in production) | insecure default | Secret for signing session cookies. Use a long random string. |
| `MASTER_PASSWORD` | No | — | Pre-initialize the vault on first run. If not set, the first password entered in the UI becomes the master password. |
| `PORT` | No | `3000` | Port to listen on. |
| `DATA_FILE` | No | `./data/vault.json` | Path to the vault file. |

## How It Works

1. On first run the vault is initialised with the master password. A random PBKDF2 salt is generated to derive an AES-256 key from the password. A separate salt + hash is stored for login verification.
2. When you log in, the server verifies the password using a constant-time PBKDF2 hash comparison, then stores the derived AES-256 key in your server-side session.
3. All password and notes fields are encrypted with AES-256-GCM (unique IV per entry). Only the encryption key travels to the server; the plaintext never touches disk.
4. Sessions expire after 8 hours of inactivity. Clicking **Lock** destroys the session immediately. Changing the master password invalidates other sessions; unlock them again using the new password.

## Vault durability

Use a single Deposit server process per vault file; DATA_FILE must refer to a regular file or a not-yet-created file, not a symlink. Updates are written to a private temporary file in the same directory, synchronized to disk, then atomically renamed into place. On Unix the directory is also synchronized. Invalid JSON, invalid vault structure or read failures are treated as storage errors rather than a request to create a new vault. Keep independent backups of the vault and store them securely; atomic replacement is not a backup. Stop the server before restoring a backup. A backup still requires the master password that was in use when it was created.

## Development

```bash
npm install
npm run dev   # ts-node-dev with hot reload
```

## License

MIT — see [LICENSE](LICENSE).
