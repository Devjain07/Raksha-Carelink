import { esc } from "./api.js";
import { complianceRingSvg, heroEcosystemSvg, pillarIconSvg } from "./graphics.js";

export function renderHomeView(container, bundle, ctx) {
  const { profile, referral_metrics, scam_scans, adherence, helplines, audit_chain } = bundle;
  const scamsBlocked = scam_scans.filter((s) => s.verdict === "Scam" || s.verdict === "Verify").length;
  const isHi = ctx.lang === "hi";

  container.innerHTML = `
    <section class="hero-shell">
      <div>
        <div class="hero-eyebrow">
          ${audit_chain?.valid ? "OWASP WAF + SHA-256 AUDIT VERIFIED • " : ""}SENIOR SAFETY &amp; RURAL CARE INFRASTRUCTURE
        </div>
        <h1 class="hero-title">
          Protect Elders From Scams &amp; Never Lose a
          <span class="hero-highlight">Clinic-to-Hospital Referral.</span>
        </h1>
        <p class="muted" style="font-size:1.02rem;margin:0 0 1.25rem;">
          Unifies <strong>Raksha AI</strong> (3-tier scam detector, <code>RKS-*</code> case IDs, 1930 cyber kit, 5s SOS),
          <strong>CareLink</strong> (SBAR rural-to-hospital referrals, MEWS triage, 108 ambulance + 30m ICU bed lock, FHIR R4),
          and an <strong>Enterprise OWASP WAF + Zero-Knowledge AES-256 Vault</strong>.
        </p>
        <div class="form-inline" style="margin-bottom:1rem;">
          <button class="btn btn-primary btn-lg" id="home-tour-btn" type="button">${isHi ? "वरिष्ठ नागरिक ऐप टूर शुरू करें" : "Start Guided App Tour (For Seniors)"}</button>
          <button class="btn btn-outline btn-lg" data-nav="raksha" type="button">Check Scam / Offline SOS</button>
          <button class="btn btn-teal btn-lg" data-nav="monitor" type="button">Live Mobile Monitor</button>
          <button class="btn btn-dark btn-lg" data-nav="referral" type="button">PHC → Hospital &amp; 108 Beds</button>
          <button class="btn btn-outline btn-lg" data-nav="vault" type="button">Confidential Docs (2FA)</button>
          <button class="btn btn-outline btn-lg" id="home-auth-btn" type="button">${ctx.authUser ? "My Private Vault" : "Private Profile Sign In"}</button>
          <button class="btn btn-outline btn-lg" id="home-setup-btn" type="button">Personalize Profile</button>
          <button class="btn btn-outline btn-lg" id="home-space-btn" type="button">Pair Phone / Family Space</button>
        </div>
        <div class="muted">
          ${ctx.authUser ? `<span class="badge badge-ok">PRIVATE ISOLATED ACCOUNT</span> ` : `<span class="badge badge-info">OPEN WORKSPACE</span> `}
          Workspace: <strong>${esc(bundle.workspace_id || "DEMO-INDIA")}</strong> • Profile: <strong>${esc(profile.full_name)}</strong> (${esc(profile.age)}y, Blood ${esc(profile.blood_group)}, ABHA ${esc(profile.abha_id)})
        </div>
      </div>

      <div>
        ${heroEcosystemSvg()}
      </div>
    </section>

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
  const spaceBtn = document.getElementById("home-space-btn");
  if (spaceBtn && ctx.openWorkspaceModal) {
    spaceBtn.addEventListener("click", ctx.openWorkspaceModal);
  }
}
