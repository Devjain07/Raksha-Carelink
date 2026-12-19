import { esc } from "./api.js";
import { complianceRingSvg, heroEcosystemSvg, pillarIconSvg, spotlightIconSvg } from "./graphics.js";

const CAT_BADGES = {
  senior: { label: "Senior / Elder", hi: "वरिष्ठ नागरिक", color: "#1e3a8a" },
  caregiver: { label: "Family Caregiver", hi: "परिजन देखभाल", color: "#0f766e" },
  clinician: { label: "Doctor / Clinician", hi: "चिकित्सक / स्वास्थ्य", color: "#4338ca" },
  personal: { label: "Individual Vault", hi: "व्यक्तिगत तिजोरी", color: "#b45309" },
  emergency_ice: { label: "Dependent ICE", hi: "विशेष देखभाल ICE", color: "#be123c" },
};

export function renderHomeView(container, bundle, ctx) {
  const { profile, referral_metrics, scam_scans, adherence, helplines, audit_chain } = bundle;
  const scamsBlocked = scam_scans.filter((s) => s.verdict === "Scam" || s.verdict === "Verify").length;
  const isHi = ctx.lang === "hi";
  const activeCat = CAT_BADGES[ctx.authUser?.account_category] || null;
  const catTag = activeCat ? (isHi ? activeCat.hi : activeCat.label) : "";

  container.innerHTML = `
    <section class="hero-shell">
      <div>
        <div class="hero-eyebrow">
          ${audit_chain?.valid ? "OWASP 17-SHIELD WAF • SHA-256 VERIFIED • " : ""}SENIOR SAFETY &amp; RURAL CARE INFRASTRUCTURE
        </div>
        <h1 class="hero-title">
          Protect Elders From Scams &amp; Never Lose a
          <span class="hero-highlight">Clinic-to-Hospital Referral.</span>
        </h1>
        <p class="muted" style="font-size:1.02rem;margin:0 0 1rem;">
          Combines <strong>Dual-Factor Private Profiles</strong>, <strong>Raksha AI Scam &amp; SOS Shield</strong>,
          <strong>Confidential 2FA Medical Vault</strong>, <strong>CareLink 108 Bed Lock &amp; FHIR R4</strong>,
          and <strong>Raksha Mitra Voice AI</strong> inside one tamper-resistant OS.
        </p>

        <div class="hero-trust-strip">
          <span class="hero-trust-chip">✓ Password + Microsoft 2FA Login</span>
          <span class="hero-trust-chip">✓ Permanent Profile Vault Folder</span>
          <span class="hero-trust-chip">✓ Live Internet Domain Verification</span>
          <span class="hero-trust-chip">✓ Offline ICE Card + QR</span>
        </div>

        <div class="form-inline" style="gap:0.65rem;">
          <button class="btn btn-primary btn-lg" id="home-tour-btn" type="button">${isHi ? "वरिष्ठ नागरिक गाइड टूर शुरू करें" : "Start Guided App Tour"}</button>
          <button class="btn btn-teal btn-lg" id="home-auth-btn" type="button">${ctx.authUser ? `Vault: ${esc(ctx.authUser.display_name)}` : "Categorized Profile Login"}</button>
          <button class="btn btn-danger btn-lg" data-nav="raksha" type="button">Check Scam / Offline SOS</button>
        </div>

        <div class="hero-cta-secondary">
          <button class="btn btn-outline" data-nav="monitor" type="button">Live Family Monitor</button>
          <button class="btn btn-outline" data-nav="referral" type="button">PHC → Hospital &amp; 108 Beds</button>
          <button class="btn btn-outline" data-nav="vault" type="button">Confidential Docs (2FA)</button>
          <button class="btn btn-outline" id="home-setup-btn" type="button">Personalize Profile</button>
          <button class="btn btn-outline" id="home-space-btn" type="button">Pair Phone / Family Space</button>
        </div>

        <div class="muted" style="font-size:0.86rem;">
          ${
            ctx.authUser
              ? `<span class="badge badge-ok">${esc(catTag || "PRIVATE VAULT")} • 2FA PROTECTED</span> `
              : `<span class="badge badge-info">OPEN WORKSPACE</span> `
          }
          Space: <strong>${esc(bundle.workspace_id || "DEMO-INDIA")}</strong> • Patient: <strong>${esc(profile.full_name)}</strong> (${esc(profile.age)}y, Blood ${esc(profile.blood_group)}, ABHA ${esc(profile.abha_id)})
        </div>
      </div>

      <div>
        ${heroEcosystemSvg()}
      </div>
    </section>

    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.65rem;">
      <div>
        <h2 style="margin:0;font-size:1.35rem;font-weight:900;">${isHi ? "ऐप की प्रमुख और सबसे सुरक्षित सुविधाएँ" : "Top Platform Features — Spotlight Access"}</h2>
        <div class="muted" style="font-size:0.86rem;">${isHi ? "एक टैप में सुरक्षा, आपातकाल और गोपनीय मेडिकल तिजोरी खोलें।" : "Attention-ready protection modules powered by dual-factor security and real-time clinical routing."}</div>
      </div>
      <span class="badge badge-info">6 Signature Shields</span>
    </div>

    <div class="spotlight-grid">
      <button class="spotlight-card" id="spot-auth-btn" type="button" style="--spot-accent:#1e3a8a;--spot-soft:#dbeafe;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("vault_2fa")}</div>
            <span class="spotlight-tag">${ctx.authUser ? esc(catTag) : "5 Categories"}</span>
          </div>
          <h3 class="spotlight-title">Categorized Profiles + Dual-Factor Login</h3>
          <p class="spotlight-desc">Organize Senior, Caregiver, Clinician, Individual &amp; Dependent accounts with permanent folders, saved password tokens, and mandatory Microsoft Authenticator 2FA.</p>
        </div>
        <div class="spotlight-footer"><span>${ctx.authUser ? "Manage Profile & 2FA" : "Choose Category & Sign In"}</span><span>→</span></div>
      </button>

      <button class="spotlight-card" data-nav="raksha" type="button" style="--spot-accent:#0f766e;--spot-soft:#ccfbf1;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("scam_web")}</div>
            <span class="spotlight-tag">${esc(scamsBlocked)} Flagged</span>
          </div>
          <h3 class="spotlight-title">Scam Link, UPI &amp; Screenshot Shield</h3>
          <p class="spotlight-desc">Detects WhatsApp frauds, fake .apk links, official brand spoofs (<code>sbi.co.in</code> etc.) with permission-gated RDAP/URLhaus web checks &amp; 1930 evidence reports.</p>
        </div>
        <div class="spotlight-footer"><span>Scan Link or Message</span><span>→</span></div>
      </button>

      <button class="spotlight-card" data-nav="raksha" type="button" style="--spot-accent:#dc2626;--spot-soft:#fee2e2;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("sos_cover")}</div>
            <span class="spotlight-tag">5s + Duress</span>
          </div>
          <h3 class="spotlight-title">One-Tap SOS, Cover Screen &amp; Safe-PIN</h3>
          <p class="spotlight-desc">Trigger 5s GPS SOS, covert Silent Duress alerts during 'Digital Arrest' threats, or flip to a disguise Cover Screen while alerting caregivers live.</p>
        </div>
        <div class="spotlight-footer"><span>Open SOS Shield</span><span>→</span></div>
      </button>

      <button class="spotlight-card" data-nav="vault" type="button" style="--spot-accent:#4338ca;--spot-soft:#e0e7ff;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("docs_vault")}</div>
            <span class="spotlight-tag">Password + 2FA</span>
          </div>
          <h3 class="spotlight-title">Confidential Medical Reports &amp; Receipts</h3>
          <p class="spotlight-desc">Store lab PDFs, discharge papers, prescriptions &amp; bills encrypted at rest — locked behind both Password and Microsoft Authenticator 2FA with zero AI access.</p>
        </div>
        <div class="spotlight-footer"><span>Unlock Confidential Docs</span><span>→</span></div>
      </button>

      <button class="spotlight-card" data-nav="referral" type="button" style="--spot-accent:#b45309;--spot-soft:#fef3c7;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("hospital_er")}</div>
            <span class="spotlight-tag">${esc(referral_metrics.closed_loop_pct)}% Closed-Loop</span>
          </div>
          <h3 class="spotlight-title">Hospital Blood/Bed Lock &amp; 108 Dispatch</h3>
          <p class="spotlight-desc">Matches blood stock &amp; ICU beds nearby, reserves a 30-minute ER bed hold, tracks ambulances live, and reconciles home discharge medications.</p>
        </div>
        <div class="spotlight-footer"><span>Route Hospital &amp; Beds</span><span>→</span></div>
      </button>

      <button class="spotlight-card" data-nav="emergency" type="button" style="--spot-accent:#be123c;--spot-soft:#ffe4e6;">
        <div>
          <div class="spotlight-head">
            <div class="spotlight-icon">${spotlightIconSvg("ice_ai")}</div>
            <span class="spotlight-tag">Offline QR + Wallet</span>
          </div>
          <h3 class="spotlight-title">Paramedic I.C.E. Card &amp; FHIR R4</h3>
          <p class="spotlight-desc">Red-flag allergies, stopped dangerous meds warnings, baseline vitals, printable cut-out Pocket Wallet Card, offline QR &amp; hospital FHIR R4 export.</p>
        </div>
        <div class="spotlight-footer"><span>Open Offline ICE Card</span><span>→</span></div>
      </button>
    </div>

    <section aria-label="Official National Emergency Helplines">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.6rem;">
        <h2 style="margin:0;font-size:1.15rem;font-weight:900;">${isHi ? "आपातकालीन राष्ट्रीय हेल्पलाइन (1-टैप कॉल)" : "India National Emergency &amp; Citizen Helplines (1-Tap Call)"}</h2>
        <span class="muted">Available offline anytime</span>
      </div>
      <div class="helpline-grid">
        ${(helplines || [])
          .map(
            (h) => `
          <a class="helpline-tile" href="tel:${esc(h.number)}">
            <div class="helpline-num">${esc(h.number)}</div>
            <div class="helpline-name">${esc(isHi ? h.hindi : h.name)}</div>
            <div class="helpline-desc">${esc(h.desc)}</div>
          </a>
        `
          )
          .join("")}
      </div>
    </section>

    <section class="metrics-strip">
      <div class="metric-card">
        <div class="metric-num">${esc(referral_metrics.closed_loop_pct)}%</div>
        <div class="metric-lbl">Closed-Loop Hospital Arrivals (${esc(referral_metrics.closed_loop_count)}/${esc(referral_metrics.total)})</div>
      </div>
      <div class="metric-card">
        <div class="metric-num" style="color:var(--danger);">${esc(referral_metrics.overdue_codes.length)} Alert</div>
        <div class="metric-lbl">Overdue In-Transit Drop-Off Watch</div>
      </div>
      <div class="metric-card">
        <div class="metric-num">${esc(scamsBlocked)} Flagged</div>
        <div class="metric-lbl">Scam Links / Screenshots Stopped</div>
      </div>
      <div class="metric-card" style="display:flex;align-items:center;justify-content:space-between;gap:0.6rem;">
        <div>
          <div class="metric-num">${esc(adherence.adherence_pct)}%</div>
          <div class="metric-lbl">Home Recovery Zone (${esc(adherence.zone)})</div>
        </div>
        ${complianceRingSvg(adherence.adherence_pct, adherence.zone)}
      </div>
    </section>

    <h2 style="margin:0 0 0.25rem;font-size:1.35rem;font-weight:900;">Integrated Platform Workspaces</h2>
    <p class="muted" style="margin:0 0 1rem;">Every module connects to real SQLite persistence, WAF protection, and tamper-evident audit logging.</p>

    <div class="pillar-grid">
      <button class="pillar-card" data-nav="raksha" type="button">
        <div>
          ${pillarIconSvg("scam")}
          <h3>1. Raksha Scam Shield</h3>
          <p>Checks WhatsApp forwards, punycode/lookalike URLs &amp; screenshots with <code>RKS-*</code> case tracking + printable 1930 cyber dossier.</p>
        </div>
        <strong style="color:var(--primary);">Open Scam Shield →</strong>
      </button>

      <button class="pillar-card" data-nav="raksha" type="button">
        <div>
          ${pillarIconSvg("sos")}
          <h3>2. Offline 112 / 108 SOS</h3>
          <p>5-second cancel countdown, offline GPS SMS payload with allergies &amp; ABHA ID, plus cached English/Hindi first-aid protocols.</p>
        </div>
        <strong style="color:var(--danger);">Open SOS &amp; First-Aid →</strong>
      </button>

      <button class="pillar-card" data-nav="referral" type="button">
        <div>
          ${pillarIconSvg("referral")}
          <h3>3. PHC → Hospital &amp; Beds</h3>
          <p>SBAR referrals, MEWS acuity score, live ICU/Oxygen bed lock (30m hold), 108 ambulance dispatch &amp; offline QR/SMS tokens.</p>
        </div>
        <strong style="color:var(--teal);">Open Referral Desk →</strong>
      </button>

      <button class="pillar-card" data-nav="recovery" type="button">
        <div>
          ${pillarIconSvg("recovery")}
          <h3>4. Home Recovery &amp; Tiers</h3>
          <p>Editable discharge confirmation cards, Green/Yellow/Red adherence tracking &amp; Tier 1/2/3 patient-controlled RBAC permissions.</p>
        </div>
        <strong style="color:var(--warn);">Open Recovery Plan →</strong>
      </button>
    </div>
  `;

  container.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => ctx.setMode(btn.getAttribute("data-nav")));
  });
  const tourBtn = document.getElementById("home-tour-btn");
  if (tourBtn && ctx.startGuidedTour) {
    tourBtn.addEventListener("click", () => ctx.startGuidedTour());
  }
  document.getElementById("home-setup-btn").addEventListener("click", ctx.openProfileModal);
  const homeAuthBtn = document.getElementById("home-auth-btn");
  if (homeAuthBtn && ctx.openAuthModal) {
    homeAuthBtn.addEventListener("click", ctx.openAuthModal);
  }
  const spotAuthBtn = document.getElementById("spot-auth-btn");
  if (spotAuthBtn && ctx.openAuthModal) {
    spotAuthBtn.addEventListener("click", ctx.openAuthModal);
  }
  const spaceBtn = document.getElementById("home-space-btn");
  if (spaceBtn && ctx.openWorkspaceModal) {
    spaceBtn.addEventListener("click", ctx.openWorkspaceModal);
  }
}
