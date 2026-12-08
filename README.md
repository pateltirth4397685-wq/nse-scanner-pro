# NSE Scanner Pro (v53)

## Run on your PC
1. Copy `settings.env.example` to `settings.env` and fill ADMIN_EMAIL, ADMIN_PASSWORD (and the database link, see below).
2. `py nse_scanner_app.py`  (keep the window open)
3. App: http://localhost:8787   Admin panel: http://localhost:8787/admin

## Database (keeps users forever) - pick ONE
- Supabase Postgres (free, Mumbai region): `DATABASE_URL=postgresql://...pooler.supabase.com:5432/postgres` (use the "Session pooler" string)
- Neon Postgres (free): `DATABASE_URL=postgresql://...neon.tech/neondb?sslmode=require`
- MongoDB Atlas (free): `MONGODB_URI=mongodb+srv://...`  (Atlas -> Network Access -> allow 0.0.0.0/0)
- Nothing set = local SQLite file `nse_users.db` (lost on Render free redeploys).

## OTP
Mail is optional. If it is not configured, the code is printed in the app window and shown to the admin
(Admin panel -> user card) for both Register and Forgot password.
Mail options: Gmail App Password (`MAIL_USER`, `MAIL_APP_PASSWORD`) on your PC, or Brevo (`BREVO_API_KEY`, `MAIL_FROM`).

## Render
Build `pip install -r requirements.txt`, Start `python nse_scanner_app.py`.
Environment: ADMIN_EMAIL, ADMIN_PASSWORD, NO_BROWSER=1, DATABASE_URL (or MONGODB_URI), optional DHAN_CLIENT_ID / DHAN_PIN / DHAN_TOTP_SECRET.
Never commit `settings.env`.

## First run without settings.env
Open http://localhost:8787 on the same PC. If no admin exists yet, the page shows "Create the admin account (first time)".
After that, Register / Log in screens appear. If the database link is wrong the page shows the reason.
