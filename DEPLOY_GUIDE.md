# RakshaCareLink — Public Cloud (Vercel) & Multi-User Deployment Guide

This guide explains how to deploy **RakshaCareLink** publicly on **Vercel** so **anyone in the world** (elders, families, NGOs, and rural PHC clinics) can open it on a mobile phone without running a laptop terminal, connect multiple phones in real time, and install it on their Home Screen as an offline-ready PWA.

---

## 1. Architecture Overview (Zero External Python Dependencies)

- **Frontend (`public/`)**: Static HTML5, CSS3, ES6 Modules (`script-src 'self'`), SVG graphics, PWA Service Worker (`sw.js`), sticky mobile dock (`<= 768px`), and an offline browser engine (`standalone_engine.js`) fallback.
- **Vercel Serverless Backend (`api/index.py` -> `raksha_carelink/server.py`)**: Pure Python 3 standard library HTTP handler (`RakshaCareLinkHandler`) with active WAF, sliding-window rate limiting, HMAC CSRF guard, and SHA-256 chained audit logs.
- **Multi-User Isolation (`?space=FAM-XXXX`)**: Every family or clinic gets its own isolated SQLite database (`/tmp/spaces/<SPACE>.db` on Vercel, or `data/spaces/<SPACE>.db` on self-hosted servers), while `DEMO-INDIA` remains available for open demos.
- **Cross-Phone Persistence on Vercel (`cloud_pull` / `cloud_push`)**: Because Vercel serverless `/tmp` is ephemeral between cold starts/regions, setting Upstash Redis / Vercel KV REST credentials syncs each workspace's SQLite snapshot automatically on writes and bundle reads.

---

## 2. Deploy to Vercel (Free Cloud Hosting — No Laptop Needed After Setup)

### Step A: Push Your Project to GitHub
1. Create a GitHub repository (or upload the `project-ideas` folder containing `raksha-carelink/`).
2. Make sure all files inside `raksha-carelink/` (`api/index.py`, `vercel.json`, `raksha_carelink/`, `public/`, `requirements.txt`) are committed and pushed. *(Keep your sibling root files intact.)*

### Step B: Import into Vercel
1. Go to **[vercel.com](https://vercel.com)** and sign in with GitHub.
2. Click **Add New → Project** and select your repository.
3. **CRITICAL SETTING — Root Directory**: Click **Edit** next to *Root Directory* and select **`raksha-carelink`** so Vercel uses `raksha-carelink/vercel.json`, `raksha-carelink/api/index.py`, and `raksha-carelink/public/`.
4. Leave Framework Preset as **Other** (`vercel.json` already configures `outputDirectory: "public"`, Python serverless `/api/(.*)` routing, and OWASP CSP headers).
5. Click **Deploy**. In ~30 seconds Vercel gives you a live HTTPS URL such as `https://raksha-carelink.vercel.app`.

---

## 3. Enable Real-Time Cross-Phone Cloud Sync (Upstash Redis — Free Tier)

Without Redis, a serverless function instance on Vercel stores data in temporary `/tmp` memory for a few minutes. Adding **Upstash Redis** makes SOS alerts, live battery/GPS pings, scam scans, and clinic referrals persist permanently across all phones and serverless instances:

1. Open your Vercel Project → **Storage** (or **Integrations → Marketplace**) → Add **Upstash Redis** (Free tier).
2. Vercel automatically attaches these environment variables (or you can paste them in **Project Settings → Environment Variables**):
   - `UPSTASH_REDIS_REST_URL` *(or `KV_REST_API_URL`)*
   - `UPSTASH_REDIS_REST_TOKEN` *(or `KV_REST_API_TOKEN`)*
3. Also add a persistent secret in **Project Settings → Environment Variables**:
   - `RAKSHA_CSRF_SECRET` = any random 32+ character string (keeps CSRF tokens valid across multiple Vercel edge instances).
4. Click **Deployments → Redeploy** once after saving environment variables.
5. Open the **Live Monitor** tab inside RakshaCareLink — verify the top banner shows **`Vercel Cloud Live`** and **`Configured (Cross-Phone Sync)`**.

---

## 4. How Public Users & Other Families Use It Safely (Private Workspaces)

Anyone visiting your public link (`https://your-app.vercel.app`) starts in the shared **`DEMO-INDIA`** showcase workspace, OR can create their own isolated private workspace in 10 seconds:

1. Tap **`Space: DEMO-INDIA`** in the top bar (or **`Pair Phone / Private Space`** on the Home/Monitor screen).
2. Under **1. Create New Private Space**, enter the elder's name, village/city, and family phone number, then tap **Create Private Space**.
   - The app assigns an isolated workspace code such as `FAM-4821`.
   - None of `FAM-4821`'s SOS events, ABHA IDs, scam logs, or clinic handoffs ever mix with `DEMO-INDIA` or other users.
3. Tap **Live Monitor** → **Copy Invite Link** (or let family members / PHCs scan the **Pair Phone QR**).
4. Opening `https://your-app.vercel.app/?space=FAM-4821` on a son's, daughter's, elder's, or ambulance phone connects all of them to the same workspace with 5-second live polling!

---

## 5. Install on Any Mobile Phone (Home Screen App / Offline PWA)

- **Android (Chrome)**: Open your Vercel URL → tap the **⋮ Menu** → **Add to Home screen** / **Install app**.
- **iPhone / iPad (Safari)**: Open your Vercel URL → tap the **Share** button → **Add to Home Screen**.
- Once opened, **Offline First-Aid, National Helplines (`112`, `108`, `1930`, `14567`), Offline ICE Medical ID QR, and Scam Shield** keep working even if mobile internet drops.

---

## 6. Alternative: Run on Your Own Server, Clinic PC, or Railway/Render

Because `requirements.txt` requires zero third-party packages on Python 3.10+, any server, NGO computer, or PaaS container can run RakshaCareLink with:

```bash
cd raksha-carelink
python app.py --host 0.0.0.0 --port 8090
```

Optional environment variables:
- `RAKSHA_CARELINK_PORT`: Port to listen on (default `8090`)
- `RAKSHA_CARELINK_DB_PATH`: Custom path for `DEMO-INDIA` SQLite file
- `RAKSHA_CSRF_SECRET`: Static HMAC secret across worker restarts
- `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN`: Optional remote Redis snapshot sync
