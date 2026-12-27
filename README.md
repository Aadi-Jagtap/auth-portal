# User Sign-Up & Authentication Portal

## Technologies
HTML, CSS, JavaScript, Node.js, Express, SQLite (`node:sqlite`), express-session, bcryptjs, express-rate-limit.

## Setup (Node 22.13 or newer)
    npm install
    npm start          # open http://localhost:3000

Optional environment variables: `PORT`, `SESSION_SECRET`, `NODE_ENV=production` (HTTPS only).
To make an admin, register first, then run `node server.js make-admin you@example.com`.

## API
| Method | Route | Purpose |
|---|---|---|
| POST | /register | Create account |
| POST | /login | Start session |
| POST | /logout | End session |
| GET, PUT | /me | View or edit profile |
| POST | /forgot-password | Create a 15-minute reset link (printed in the server console) |
| POST | /reset-password | Set a new password |
| GET | /admin/users | List users (admin only) |

## Database
See `schema.sql`. Screenshot: open `users.db` in DB Browser for SQLite, "Database Structure" tab.

## Security
bcrypt (cost 12), parameterised queries, server-side validation, HttpOnly SameSite cookie,
session regeneration on login, rate limiting, hashed reset tokens.

## Limitations
Sessions are held in memory (lost on restart). Reset links are not emailed.

## Demo checklist
Invalid input, sign up, duplicate email, wrong password, log in, edit profile, log out,
password reset, admin user list.
