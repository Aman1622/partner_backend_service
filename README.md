# Partner A Backend Service (Flask)

Lightweight Partner A backend implementing **user signup/login** and **server-to-server Planify Partner SDK session management** (keeping `X-Api-Key`, `X-Api-Secret`, and Planify `refresh_token` strictly on the server).

## Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | None | Health check |
| `POST` | `/api/auth/signup` | None | Create Partner A user (`phone`/`email` + `password`) + optional Planify SDK `access_token` |
| `POST` | `/api/auth/login` | None | Login Partner A user + fresh Planify SDK `access_token` |
| `GET` | `/api/auth/me` | `Bearer <partner_token>` | Current Partner A user |
| `POST` | `/api/sdk/session` | `Bearer <partner_token>` | Mint fresh Planify SDK `access_token` |
| `POST` | `/api/sdk/refresh` | `Bearer <partner_token>` | Rotate stored Planify `refresh_token` (falls back to `/auth/session/`) and return new `access_token` |
| `POST` | `/api/sdk/logout` | `Bearer <partner_token>` | Revoke Planify session and delete stored `refresh_token` |

## Run Locally

```bash
conda activate partner_backend_service
export PLANIFY_BASE_URL=https://testing.planify.in
export PLANIFY_API_KEY=pk_your_partner_a_key
export PLANIFY_API_SECRET=sk_your_partner_a_secret
export PARTNER_SECRET_KEY=any_random_secret_string
export ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173

python tests.py
python app.py
```

Server starts at `http://127.0.0.1:5001`.

## Deploy on Render

1. Push this folder to a GitHub repo.
2. In Render Dashboard -> **New +** -> **Web Service** (or use `render.yaml`):
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 60`
3. Set Environment Variables in Render:
   - `PLANIFY_BASE_URL` = `https://testing.planify.in`
   - `PLANIFY_API_KEY` = `<Partner A pk_...>`
   - `PLANIFY_API_SECRET` = `<Partner A sk_...>`
   - `PARTNER_SECRET_KEY` = `<random secret>`
   - `ALLOWED_ORIGINS` = `http://localhost:3000,http://localhost:5173` *(plus your frontend URL)*
