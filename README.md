# MR KIMZ INTERNET: full-stack website

**Front end:** HTML, CSS, JavaScript (`public/index.html`, one file)
**Back end:** Java 17+ (`Server.java`), no libraries or build tools needed
**Storage:** a plain file, `data/users.tsv` (created automatically)

## Run it
1. Install Java 17 or newer (https://adoptium.net).
2. Windows: double-click `run.bat`. Mac/Linux: run `./run.sh`
   (or `java Server.java` in this folder).
3. Open http://localhost:8080

Opening `public/index.html` directly still shows the whole site, but sign-in needs the server.
Use another port with `PORT=9000 java Server.java`.

## What the Java server does
| Endpoint | Purpose |
|---|---|
| POST /api/register | create a client account (name, email, password of 8+ characters) |
| POST /api/login | sign in |
| POST /api/logout | sign out |
| GET  /api/me | who is signed in |
| POST /api/plan | save the client's chosen plan |

Security built in: PBKDF2-SHA256 password hashing with a random salt per user, HttpOnly SameSite
session cookies, JSON-only POSTs, lockout after 5 wrong passwords per 10 minutes, and protection
against path tricks when serving files.

## Before going live
- Put it behind HTTPS (Nginx, Caddy or Cloudflare) and add `Secure` to the cookie in `Server.java`.
- Sessions live in memory, so clients sign in again after a restart. Accounts are kept in `data/`.
- Back up `data/users.tsv`. For many clients, move storage to PostgreSQL or MySQL.
- Password reset is by WhatsApp for now. Payments and plan activation are handled by your team.
- Review the Privacy Policy text in `index.html` against how you handle data.
