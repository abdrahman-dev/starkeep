# Starkeep Postman collection

## Run the reference app

From the repository root, start the reference app with Docker Compose. Choose the
adapter first; the Compose app service starts both databases and applies the
Prisma migrations when `ADAPTER=prisma`:

```powershell
$env:ADAPTER = "prisma"
docker compose up -d app
```

The app listens at `http://localhost:3000` by default. To use MongoDB instead,
set `$env:ADAPTER = "mongoose"` before `docker compose up -d app`.

## Import and configure

1. In Postman, import `starkeep-auth.postman_collection.json` and
   `starkeep-local.postman_environment.json`.
2. Select the **Starkeep Local** environment.
3. Set a unique `email` and a strong `password` (at least eight characters with
   uppercase, lowercase, number, and special character). Set `newPassword` for
   the password reset request.
4. Send **Register**, then copy the verification OTP from the development app
   log into `otp` and send **Verify email**.
5. Send **Login**. Its test script stores the access and refresh cookie values in
   the environment. Use **Get current user**, **Refresh**, and **Logout** next.
   Refresh replaces the saved values; logout clears them.
6. For password reset, send **Forgot password**, copy the logged OTP into `otp`,
   then send **Reset password**.

## Run the collection

Run the collection in order for the local password flow. Google and GitHub
requests are manual checks: set a real Google ID token for **Google login**, or
issue GitHub state, complete provider authorization in a browser, and set the
returned one-time authorization code in `githubCode` before **GitHub login**.
Provider credentials and tokens are intentionally not included in the exported
environment.
