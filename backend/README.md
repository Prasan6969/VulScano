# VulScano Secure Auth Module

Production-style authentication module for **AI-Powered Network Vulnerability Scanner and Report Generator**.

## Features

- JWT access + refresh token authentication via secure cookies
- Refresh token rotation with server-side session revocation
- Bcrypt password hashing
- Signup, login, logout, forgot password, reset password, change password
- Role-based access control (`client_user`, `technical_user`, `admin`)
- Account lockout after repeated failures
- CAPTCHA gate after configurable failed attempts
- CSRF protection for public auth endpoints
- Rate limiting on auth routes
- Audit logging for security-critical actions
- Default admin seed with forced password change on first login

## Folder Structure

```text
backend/
  app.py
  config.py
  extensions.py
  requirements.txt
  .env.example
  models/
    db.py
  routes/
    auth.py
    admin.py
  utils/
    validators.py
    security.py
    rbac.py
  sql/
    schema.sql
```

## Setup

1. Create and activate virtualenv.
2. Install dependencies:
   - `pip install -r requirements.txt`
3. Copy env file:
   - `cp .env.example .env`
4. Create MySQL database and run:
   - `sql/schema.sql`
5. Start app:
   - `python app.py`

## Default Admin

- Email: `admin@scanner.com`
- Password: `ChangeImmediately123!`
- `force_password_change` is enabled by default.

## API Endpoints

- `POST /api/auth/signup`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `POST /api/auth/refresh`
- `POST /api/auth/forgot-password`
- `POST /api/auth/reset-password`
- `POST /api/auth/change-password`
- `GET /api/auth/me`
- `GET /api/dashboard/overview`

Admin only:
- `GET /api/admin/users`
- `PATCH /api/admin/users/<id>/role`
- `DELETE /api/admin/users/<id>`

## Security Notes

- Set `JWT_COOKIE_SECURE=true` in production over HTTPS.
- Replace `SECRET_KEY` and `JWT_SECRET_KEY` with long random values.
- Use Redis-backed limiter storage in production for horizontal scale.
- Replace forgot-password placeholder token response with email delivery provider.
