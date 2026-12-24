# Deploying Messenger to Cloud Run (Single Service, Single Instance + IAP)

This guide deploys **both** the Rust `messenger-server` and the built React web frontend (`web/dist`) inside **one Cloud Run service**, pinned to **one instance**, and locked to specific Google accounts with **Cloud Run Direct IAP** (no Load Balancer required).

## Why Single-Service, Single-Instance?

- **One Cloud Run service** serves `/`, static assets, `/api/*`, `/ws`, and `/health` from the same origin — zero CORS configuration and lowest Cloud Run cost.
- **`--min-instances=1 --max-instances=1`** keeps all WebSocket connections inside one [`ConnectionHub`](../src/hub.rs) and gives `db-engine` exclusive access to its local `.db` file.
- **Automatic startup backfill (`MIRROR_BACKFILL_ON_START=true`)**: Cloud Run's `/tmp/messenger_custom.db` is ephemeral and resets on redeploy/restart. On startup, `messenger-server` detects an empty `db-engine` file and automatically replays existing PostgreSQL rows into `db-engine` before serving traffic, keeping 1-to-1 parity intact.
- **Direct IAP (`--iap`)**: Google enforces Google-account login at the edge before any request reaches your container — protecting both your custom domain and the default `*.run.app` URL while Milestone 1 uses lightweight username login.

---

## 1. Prerequisites

- A Google Cloud project with billing enabled and `gcloud` CLI authenticated:
  ```bash
  export PROJECT_ID="your-gcp-project-id"
  export REGION="us-central1"
  export SERVICE="messenger"

  gcloud config set project "$PROJECT_ID"
  gcloud services enable \
    run.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
    secretmanager.googleapis.com \
    iap.googleapis.com
  ```

- A **PostgreSQL** database:
  - **Lowest-cost test option (\$0/mo):** Use a managed Postgres free tier (e.g., Neon or Supabase) with TLS (`DATABASE_URL="postgres://user:pass@host/db?sslmode=require"` — `sqlx` `tls-rustls` is built in).
  - **All-GCP option:** Create a Cloud SQL for PostgreSQL instance and connect via Unix socket:
    `DATABASE_URL="postgres://messenger:PASSWORD@localhost/messenger?host=/cloudsql/PROJECT:REGION:INSTANCE"` (and pass `--add-cloudsql-instances="$PROJECT_ID:$REGION:INSTANCE"` to `gcloud run deploy`).

---

## 2. Store Secrets in Secret Manager

Generate an admin token for the DB Parity Inspector and store both secrets:

```bash
printf '%s' "postgres://USER:PASS@HOST/DB?sslmode=require" \
  | gcloud secrets create messenger-database-url --data-file=-

openssl rand -hex 32 \
  | tr -d '\n' \
  | gcloud secrets create messenger-admin-token --data-file=-
```

Grant your Cloud Run runtime service account access to read them:

```bash
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
RUNTIME_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

for SECRET in messenger-database-url messenger-admin-token; do
  gcloud secrets add-iam-policy-binding "$SECRET" \
    --member="serviceAccount:${RUNTIME_SA}" \
    --role="roles/secretmanager.secretAccessor"
done
```

---

## 3. Build & Deploy (1 Service, 1 Instance, IAP Enabled)

```bash
gcloud run deploy "$SERVICE" \
  --source . \
  --region "$REGION" \
  --no-allow-unauthenticated \
  --iap \
  --min-instances 1 \
  --max-instances 1 \
  --concurrency 80 \
  --cpu 1 \
  --memory 512Mi \
  --timeout 3600 \
  --set-env-vars "STATIC_DIR=/app/static,CUSTOM_DB_PATH=/tmp/messenger_custom.db,MIRROR_MODE=sync,MIRROR_BACKFILL_ON_START=true" \
  --set-secrets "DATABASE_URL=messenger-database-url:latest,ADMIN_TOKEN=messenger-admin-token:latest"
```

*(If using Cloud SQL instead of an external TLS Postgres host, add `--add-cloudsql-instances="${PROJECT_ID}:${REGION}:YOUR_INSTANCE"`.)*

> **Note:** Cloud Run's `--timeout 3600` allows WebSocket connections to stay open up to 60 minutes. When Cloud Run recycles a socket, the web client automatically reconnects with jitter and catches up seamlessly via `after_seq`.

---

## 4. Allowlist Specific Google Accounts via IAP

Grant access only to the specific Google accounts (or Google Group) you want to test with:

```bash
gcloud beta iap web add-iam-policy-binding \
  --region="$REGION" \
  --resource-type=cloud-run \
  --service="$SERVICE" \
  --member="user:you@gmail.com" \
  --role="roles/iap.httpsResourceAccessor"
```

Repeat `--member="user:friend@gmail.com"` for each tester (or use `group:testers@yourdomain.com`). Anyone not on this list is blocked by Google before reaching the app.

---

## 5. Optional: Map Your Custom Domain

1. In Cloud Run → **Manage Custom Domains** (or `gcloud beta run domain-mappings create --service "$SERVICE" --domain chat.yourdomain.com --region "$REGION"`), map your domain.
2. Add the DNS records shown by Cloud Run at your registrar.
3. Because Direct IAP is attached to the Cloud Run service itself, **both** `https://chat.yourdomain.com` and the default `*.run.app` URL enforce the exact same Google-account allowlist.
4. Set `ALLOWED_ORIGINS="https://chat.yourdomain.com"` if you want strict CORS allowlisting in addition to same-origin serving.

---

## 6. Testing Locally in Single-Service Mode

You can test the exact same single-port mode locally before deploying:

```bash
(cd web && npm ci && npm run build)
export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
export CUSTOM_DB_PATH="./messenger_custom.db"
export STATIC_DIR="./web/dist"
export ADMIN_TOKEN="dev-admin-token"
export PORT=8080
cargo run
```

Open `http://127.0.0.1:8080` — the Rust server serves the built UI, `/api/v1/*`, `/ws`, and `/health` from one port.
