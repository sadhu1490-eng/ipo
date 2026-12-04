# Group Lending & Profit Tracker (Node.js + Neon PostgreSQL)

Responsive web app based on the supplied `group_lending_tracker_app.html` UI.

## Roles
- **ADMIN**: full access; can create users and assign transactions to Transaction Users.
- **TRANSACTION_USER**: read-only; receives only the loan/profit/inter-lender records explicitly assigned by an Admin. The API filters records on the server. It cannot access admin endpoints or write data.

## Local setup (Windows / VS Code)
1. Install Node.js 20 LTS or newer.
2. Open this project folder in VS Code.
3. Copy `.env.example` to `.env`.
4. In `.env`, paste your Neon connection string into `DATABASE_URL`. Keep `?sslmode=require` at the end.
5. Set a long random `JWT_SECRET` and a strong `ADMIN_PASSWORD` (at least 12 characters recommended). Do not share `.env` or upload it to GitHub.
6. Open Terminal in VS Code and run:
   ```powershell
   npm install
   npm start
   ```
7. Open `http://localhost:10000` and sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD` from `.env`.

The database schema is created automatically at first start. The first admin account is also created automatically if it does not exist.

## Neon setup
1. Create a free Neon project.
2. Copy its pooled or direct connection string.
3. Put it in Render's `DATABASE_URL` environment variable. Use SSL (`sslmode=require`).

## Render deployment
1. Push this folder to a private GitHub repository (do not include `.env`).
2. In Render, create **New + → Web Service** and connect the repository.
3. Build command: `npm install`; Start command: `npm start`.
4. Add environment variables: `DATABASE_URL`, `JWT_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`.
5. Deploy. Open the Render URL and log in.

## Assign transactions to a Transaction User
1. Log in as Admin.
2. Open User Management and create a user with role **Transaction User**.
3. In Loan Ledger, Profit Details, or Inter-Lender Loans, choose that user in **Assign transaction to user** before saving.
4. That user will see the assigned transactions only. Related lender/borrower names are included only when needed for those assigned transactions.

## Important notes before using real financial data
- This is an initial conversion build. Thoroughly test calculations, repayment edits, deletion cascades, restore/backup and report totals with test data before importing real records.
- The original UI stores proof screenshots as data URLs. This build currently retains that behavior in PostgreSQL JSONB. For long-term production use, move proof files to dedicated object storage (for example Cloudinary or S3-compatible storage) and keep only secure file URLs in PostgreSQL.
- Render free web services can sleep when idle and their local filesystem is ephemeral. This app stores business data in Neon, not on Render's disk. Do not rely on a free host as your only backup; export backups regularly and keep an independent copy.
- Configure a strong unique admin password and JWT secret. Do not use sample credentials in production.
- User assignments are enforced by the API. Only Admin can create/update data; Transaction Users are view-only.
