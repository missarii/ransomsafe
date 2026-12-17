# RansomSafe

RansomSafe is a hybrid ransomware protection demo. It has a local Node.js agent and a web dashboard.

## What it includes

- SHA-256 file integrity monitoring for registered files
- Behaviour-based detection for rapid bulk file changes
- Protected versioned backups
- Manual and automatic file recovery
- Real-time dashboard, alerts, incidents, backups, and security policies

## Requirements

- Node.js 18 or newer
- npm

## Install and run

```bash
npm install
npm start
```

Open `http://localhost:3000` in your browser.

Default login:

- Username: `admin`
- Password: `admin123`

## Pages

- `/` - Sign in, create an account, or request a password reset
- `/dashboard` - File status, alerts, and simulation tools
- `/alerts` - Active alerts and incident history
- `/backup` - Backup list and restore actions
- `/settings` - Security policy settings

## API routes

- `POST /api/auth/login`
- `POST /api/auth/register`
- `POST /api/auth/forgot-password`
- `POST /api/auth/reset-password`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/stats`
- `GET /api/files`
- `GET /api/alerts`
- `POST /api/alerts/:id/resolve`
- `GET /api/backups`
- `POST /api/backups/:id/restore`
- `GET /api/incidents`
- `GET /api/policies`
- `PUT /api/policies`
- `GET /api/agent/status`
- `POST /api/simulate/modify`
- `POST /api/simulate/bulk`
- `GET /api/health`

## Data storage

The app stores JSON data in the `data` folder. Backups are stored in the `backups` folder.

## Demo mode

The dashboard includes simulation buttons. They create modified file records, alerts, incidents, and backups without changing real files. The agent also creates an initial hash scan when it starts.

## Notes

- The file watcher is not enabled in this demo. Detection is simulated through the dashboard buttons.
- Passwords are hashed with SHA-256 and a fixed salt.
- Sessions are stored in memory, so they reset when the server restarts.