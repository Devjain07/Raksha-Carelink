# RakshaCareLink — Vercel Cloud Web App (Mobile-Ready Without Laptop Backend)

**RakshaCareLink** unifies **Rāksha / Raksha AI**, **CareLink / CareLink MedCare**, **ABDM / 108 Ambulance Referral Systems**, **1930 Golden-Hour Cyber Fraud Defense**, and an **Enterprise OWASP Application Security Stack**—packaged as a **Vercel Serverless + Progressive Web App** so you can open and use it on any mobile phone with real-time data without running a laptop terminal.

---

## Deploying to Vercel (Open on Any Mobile Phone)

### Method 1: GitHub → Vercel (Recommended — Zero CLI Needed)
1. Push the `raksha-carelink/` folder as a repository (or select `raksha-carelink` as the **Root Directory** inside Vercel Project Settings).
2. Vercel reads [`vercel.json`](vercel.json) automatically:
   - Serves [`public/`](public/index.html) over global HTTPS CDN (`outputDirectory: "public"`).
   - Routes all `/api/*` requests to Vercel's Python Serverless Function [`api/index.py`](api/index.py).
   - Applies OWASP CSP, `X-Frame-Options: DENY`, HSTS, and `no-store` API headers at the CDN edge.
3. *(Optional)* Set `RAKSHA_CSRF_SECRET` in Vercel → Project Settings → Environment Variables for a custom HMAC signing key.
4. Open `https://<your-app>.vercel.app` directly on **iPhone Safari** or **Android Chrome** (tap **Share → Add to Home Screen** / **Install App** for full-screen mobile use).

### Method 2: Vercel CLI (`vercel --prod`)
```bash
cd raksha-carelink
npx vercel --prod
```

### Real-Time Hybrid Engine (Cloud Serverless + Browser Engine)
* **Cloud Mode (`Cloud Live`):** Uses Vercel Python Serverless [`api/index.py`](api/index.py) + SQLite (`/tmp/raksha_carelink.db` on Vercel) with real-time 15-second sync and `BroadcastChannel` multi-tab updates.
* **Zero-Backend / Offline Resilience (`Live Standalone`):** Includes [`public/js/standalone_engine.js`](public/js/standalone_engine.js) and [`public/js/qr_client.js`](public/js/qr_client.js), ensuring mobile phones retain live scam classification, caller/APK checks, SBAR referrals, QR generation, and local persistence even during rural dead zones or static-only hosting.

---

## Local Development & Automated Tests

Run locally on Windows/macOS/Linux:
```powershell
cd raksha-carelink
python app.py --open-browser
```

Run automated security, Vercel serverless handler, and clinical tests:
```powershell
python -m unittest discover -s raksha-carelink/tests -v
```
