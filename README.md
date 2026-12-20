# Zeviora (Phase 1: email OTP login)

Structure:

- `src/worker.js` - API (request code, verify code, session, logout)
- `public/` - website (login page, logo icon)
- `schema.sql` - D1 database tables
- `wrangler.toml` - Cloudflare config (paste your D1 database id in it)

Secrets (set in Cloudflare, never in code):

- `BREVO_API_KEY` - Brevo API key
- `OTP_SECRET` - any long random string

Sender email is set in `wrangler.toml` (`MAIL_FROM`) and must be verified as a sender in Brevo.
