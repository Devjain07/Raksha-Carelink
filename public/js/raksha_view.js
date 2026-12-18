import { apiRequest, esc } from "./api.js";
import { scamMeterSvg } from "./graphics.js";
import { speakText, startVoiceInput } from "./voice.js";

let deadmanInterval = null;
let decoyCoverActive = false;

function compressPreview(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const scale = Math.min(1, 420 / Math.max(1, img.width));
        const c = document.createElement("canvas");
        c.width = Math.round(img.width * scale);
        c.height = Math.round(img.height * scale);
        c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
        resolve(c.toDataURL("image/jpeg", 0.72));
      };
      img.onerror = () => reject(new Error("Invalid image file"));
      img.src = String(reader.result);
    };
    reader.onerror = () => reject(new Error("Cannot read image"));
    reader.readAsDataURL(file);
  });
}

function formatCountdown(msRemaining) {
  const secs = Math.max(0, Math.ceil(msRemaining / 1000));
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function safePhoneDigits(raw) {
  return String(raw || "").replace(/[^+\d]/g, "");
}

export function renderRakshaView(container, bundle, ctx) {
  if (deadmanInterval) {
    clearInterval(deadmanInterval);
    deadmanInterval = null;
  }

  const {
    profile,
    scam_scans,
    sos_events,
    first_aid,
    scam_quiz,
    threat_blocklist = [],
    sos_security = {},
    safety_checkins = [],
  } = bundle;

  const maskedSos = ctx.getMaskedSosIds ? ctx.getMaskedSosIds() : [];
  const maskedHolds = ctx.getMaskedHoldIds ? ctx.getMaskedHoldIds() : [];
  const activeSos = (sos_events || []).find((s) => s.active === 1 && !maskedSos.includes(s.id));
  const armedCheckin = (safety_checkins || []).find((c) => c.status === "ARMED") || null;
  const isHi = ctx.lang === "hi";
  const latestScan = scam_scans[0] || null;
  const pinLocked = Boolean(sos_security.pin_lock_enabled);
  const sirenOn = ctx.isSirenActive ? ctx.isSirenActive() : false;
  const primaryPhone = safePhoneDigits(profile.trusted_contacts?.[0]?.phone);

  const ghKey = `rc_gh_steps_${bundle.workspace_id || "DEMO-INDIA"}`;
  let savedGhSteps = [];
  try {
    savedGhSteps = JSON.parse(localStorage.getItem(ghKey) || "[]");
  } catch {
    savedGhSteps = [];
  }

  const ghSteps = [
    "1. Disconnect the scammer's call immediately & turn off screen-sharing / uninstall AnyDesk.",
    "2. Dial ##002# immediately to erase any scammer-activated *401* / **21* OTP call forwarding.",
    "3. Capture screenshots of chat, scammer UPI ID/QR, and transaction UTR number.",
    "4. Freeze UPI / NetBanking / Debit card via your bank's official app or toll-free helpline.",
    "5. Call 1930 immediately with UTR, exact rupee amount, date/time, and bank account.",
    "6. File ticket on cybercrime.gov.in and record the Acknowledgement Number & Evidence Seal.",
  ];

  container.innerHTML = `
    <section class="sos-banner no-print">
      <div>
        <div style="font-size:0.8rem;font-weight:800;letter-spacing:0.05em;">OFFLINE-FIRST EMERGENCY &amp; 112 / 108 / 1930 DIALERS</div>
        <h1 style="margin:0.2rem 0 0;font-size:1.55rem;">
          ${isHi ? "आपातकालीन SOS और साइबर सुरक्षा" : "Raksha Offline SOS, Scam Shield &amp; Coercion Guard"}
        </h1>
        <div style="opacity:0.93;">
          ${
            isHi
              ? "5-सेकंड कैंसल • साइलेंट/ड्यूरेस PIN सुरक्षा • UPI/कॉलर/APK जांच • 1930 किट"
              : "5s Cancel • Silent/Duress PIN Coercion Guard • Dead-Man Timer • UPI QR &amp; Caller/APK Shield"
          }
        </div>
      </div>
      <div class="form-inline">
        <a href="tel:112" class="btn btn-outline btn-lg" style="color:#b91c1c;background:#fff;">Call 112</a>
        <a href="tel:108" class="btn btn-outline btn-lg" style="color:#0f766e;background:#fff;">Call 108 Amb</a>
        <a href="tel:1930" class="btn btn-outline btn-lg" style="color:#1e3a8a;background:#fff;">Call 1930 Cyber</a>
        <button id="btn-trigger-sos" class="btn btn-lg" style="background:#0f172a;color:#fff;" type="button">
          ${isHi ? "आपातकालीन SOS भेजें" : "TRIGGER 5s SOS"}
        </button>
        <button id="btn-silent-sos" class="btn btn-outline" style="background:#fff;color:#0f172a;" type="button">
          ${isHi ? "साइलेंट SOS (चुपचाप)" : "Silent SOS (Covert)"}
        </button>
        <button id="btn-siren-toggle" class="btn ${sirenOn ? "btn-warn" : "btn-outline"}" style="${sirenOn ? "" : "background:#fff;color:#b91c1c;"}" type="button">
          ${sirenOn ? "Stop Siren" : "Distress Siren"}
        </button>
        <button id="btn-decoy-cover" class="btn btn-outline" style="background:rgba(255,255,255,0.16);color:#fff;border-color:rgba(255,255,255,0.45);" type="button">
          Cover Screen
        </button>
      </div>
    </section>

    ${
      activeSos
        ? `<div class="alert-banner danger no-print">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:0.75rem;">
              <div style="flex:1;min-width:240px;">
                <div class="form-inline" style="margin-bottom:0.35rem;">
                  <strong>ACTIVE SOS ALERT (${esc(activeSos.created_at.replace("T", " ").slice(0, 16))} UTC)</strong>
                  ${activeSos.sos_ref ? `<span class="badge badge-info">${esc(activeSos.sos_ref)}</span>` : ""}
                  ${activeSos.silent_mode ? `<span class="badge badge-yellow">SILENT COVERT</span>` : ""}
                  ${activeSos.redact_medical ? `<span class="badge badge-ok">MEDICAL REDACTED</span>` : ""}
                </div>
                <div style="margin:0.3rem 0;">Offline SMS Ready: <code>${esc(activeSos.sms_payload)}</code></div>
                ${
                  activeSos.verification_hash
                    ? `<div class="muted" style="font-size:0.78rem;">Tamper-Proof SOS Checksum: <code>${esc(activeSos.verification_hash.slice(0, 20))}...</code></div>`
                    : ""
                }
              </div>
              <div class="form-inline">
                <button id="btn-copy-sos-sms" class="btn btn-outline" type="button">Copy SOS SMS</button>
                ${
                  primaryPhone
                    ? `<a class="btn btn-primary" href="sms:${esc(primaryPhone)}?&body=${encodeURIComponent(activeSos.sms_payload)}">SMS ${esc(profile.trusted_contacts?.[0]?.name || "Contact")}</a>`
                    : ""
                }
                ${
                  pinLocked
                    ? `<input id="sos-resolve-pin" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="Safe-PIN (or Duress)" style="width:165px;" />`
                    : ""
                }
                <button id="btn-resolve-sos" class="btn btn-danger" data-sos-id="${activeSos.id}" type="button">Mark Safe / Resolve</button>
              </div>
            </div>
          </div>`
        : ""
    }

    <div class="grid-2">
      <div>
        <section class="card">
          <div class="card-header no-print">
            <div>
              <h2 class="card-title">${isHi ? "संदिग्ध संदेश, लिंक या स्क्रीनशॉट जांचें" : "3-Tier Scam Classifier &amp; Evidence Dossier (RKS-*)"}</h2>
              <div class="muted">Detects OTP traps, <code>*401*</code> call-forwarding hijacks, voice-clone scams, homoglyph URLs &amp; UPI lures + SHA-256 sealed 1930 dossier</div>
            </div>
            <button id="btn-scam-mic" class="chip-btn" type="button">Voice</button>
          </div>

          <div class="form-row no-print">
            <div class="grid-2" style="gap:0.6rem;">
              <select id="rc-input-type" class="select">
                <option>WhatsApp / SMS</option>
                <option>Suspicious Link / URL</option>
                <option>Screenshot Notice</option>
                <option>Phone Call Script</option>
                <option>UPI Payment / QR</option>
              </select>
              <input id="rc-url-input" class="input" placeholder="Optional URL or upi://pay?... link" />
            </div>

            <textarea id="rc-scam-text" class="textarea" placeholder="Paste WhatsApp forward, call script, USSD code (*401*...), or suspicious screenshot text..."></textarea>

            <label class="muted" style="font-weight:700;">Optional Suspicious Screenshot Upload:
              <input id="rc-shot-file" class="input" type="file" accept="image/*" style="margin-top:0.3rem;" />
            </label>

            <div class="form-inline">
              <button id="btn-run-classify" class="btn btn-primary btn-lg" type="button">Classify Safety Now</button>
              <button class="chip-btn" data-preset="digital_arrest" type="button">Digital Arrest</button>
              <button class="chip-btn" data-preset="abha" type="button">Fake ABHA Link</button>
              <button class="chip-btn" data-preset="ussd_hijack" type="button">*401* OTP Hijack</button>
              <button class="chip-btn" data-preset="voice_clone" type="button">Voice-Clone Trap</button>
              <button class="chip-btn" data-preset="safe" type="button">Safe Clinic SMS</button>
            </div>
          </div>

          <div id="scam-live-result">
            ${latestScan ? renderScanCardHtml(latestScan, isHi, pinLocked, maskedHolds) : ""}
          </div>

          <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" class="no-print" />
          <h3 class="card-title no-print" style="font-size:1rem;">UPI QR &amp; Payment Handle Security Auditor</h3>
          <p class="muted no-print">Paste a <code>upi://pay?pa=...&amp;am=...</code> QR payload or UPI ID (e.g. <code>sbi-refund@ybl</code>) to detect PIN-to-receive traps &amp; hidden amount tampering.</p>
          <div class="form-row no-print">
            <input id="upi-audit-input" class="input" placeholder="e.g. upi://pay?pa=kyc-verify@ybl&amp;pn=SBI%20Help&amp;am=49999&amp;tn=Rs%201%20Verify" />
            <div class="form-inline">
              <input id="upi-audit-ctx" class="input" style="flex:1;" placeholder="Optional message context (e.g. Scan QR to receive refund)" />
              <button id="btn-audit-upi" class="btn btn-primary" type="button">Audit UPI / QR</button>
            </div>
            <div class="form-inline">
              <button class="chip-btn" data-upi-preset="tamper" type="button">Try ₹1 → ₹49,999 Tamper QR</button>
              <button class="chip-btn" data-upi-preset="collect" type="button">Try Refund PIN Trap</button>
            </div>
            <div id="upi-audit-result"></div>
          </div>

          <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" class="no-print" />
          <h3 class="card-title no-print" style="font-size:1rem;">Remote Caller, USSD, SMS Header &amp; Anti-APK Guard</h3>
          <p class="muted no-print">Screen foreign police spoofs, <code>*401*</code> forwarding codes, TRAI SMS headers (<code>AD-SBIINB-S</code>), or disguised <code>.apk</code>/<code>.exe</code> files.</p>
          <div class="form-row no-print">
            <div class="form-inline">
              <input id="caller-apk-input" class="input" style="flex:1;" placeholder="e.g. +92-300-1122334, RTO_eChallan.pdf.apk, *401*9876543210#, or AD-SBIINB-S" />
              <button id="btn-check-caller" class="btn btn-teal" type="button">Check Caller / APK</button>
            </div>
            <div class="form-inline">
              <button class="chip-btn" data-capk="RTO_eChallan.pdf.apk" type="button">Try .pdf.apk Disguise</button>
              <button class="chip-btn" data-capk="*401*9876543210#" type="button">Try *401* Hijack</button>
              <button class="chip-btn" data-capk="+92-312-9988776" type="button">Try Foreign Police Spoof</button>
              <button class="chip-btn" data-capk="AD-SBIINB-S" type="button">Try Verified -S Header</button>
            </div>
            <div id="caller-apk-result"></div>
          </div>
        </section>

        <section class="card no-print">
          <div class="card-header">
            <div>
              <h2 class="card-title">Personal Quarantine Blocklist</h2>
              <div class="muted">Any blocked phone number, domain, UPI ID, or APK automatically scores <strong>100/100 Scam</strong> on future checks.</div>
            </div>
            <span class="badge badge-info">${threat_blocklist.length} Blocked</span>
          </div>

          <div class="form-row">
            <div class="grid-2" style="gap:0.5rem;">
              <select id="bl-type" class="select">
                <option value="Phone Number">Phone Number</option>
                <option value="Domain / URL">Domain / URL</option>
                <option value="UPI ID">UPI ID</option>
                <option value="APK / File">APK / File</option>
              </select>
              <input id="bl-value" class="input" placeholder="Value to block (e.g. +92-300-9911223 or scam@ybl)" />
            </div>
            <div class="form-inline">
              <input id="bl-reason" class="input" style="flex:1;" placeholder="Reason (optional, e.g. Impersonated bank officer)" />
              <button id="btn-add-blocklist" class="btn btn-dark" type="button">Quarantine / Block</button>
            </div>
          </div>

          ${
            threat_blocklist.length
              ? threat_blocklist
                  .slice(0, 8)
                  .map(
                    (b) => `
                  <div class="item-row">
                    <div>
                      <span class="badge badge-scam">${esc(b.indicator_type)}</span>
                      <strong style="margin-left:0.4rem;"><code>${esc(b.indicator_value)}</code></strong>
                      <div class="muted" style="font-size:0.82rem;">${esc(b.reason)} • Added by ${esc(b.added_by)}</div>
                    </div>
                    <button class="btn btn-outline" data-remove-bl="${b.id}" type="button">Unblock</button>
                  </div>`
                  )
                  .join("")
              : `<div class="muted">No custom blocked indicators yet.</div>`
          }
        </section>
      </div>

      <div class="no-print">
        <section class="card" style="border-top:4px solid var(--primary);">
          <div class="card-header">
            <div>
              <h2 class="card-title">SOS Security Vault: Safe-PIN &amp; Coercion Duress Guard</h2>
              <div class="muted">Prevents scammers or intruders from forcing you to cancel an SOS or dismiss a Scam Safe-Hold.</div>
            </div>
            <span class="badge badge-${pinLocked ? "ok" : "verify"}">${pinLocked ? "PIN LOCK ARMED" : "OPEN DEMO MODE"}</span>
          </div>

          <div class="form-inline" style="margin-bottom:0.65rem;">
            <span class="badge badge-${sos_security.has_duress_pin ? "scam" : "info"}">
              ${sos_security.has_duress_pin ? "Duress Trap PIN: Active" : "Duress Trap PIN: Not Set"}
            </span>
            <span class="badge badge-${sos_security.silent_default ? "yellow" : "info"}">
              ${sos_security.silent_default ? "Default: Silent SOS" : "Default: 5s Audible"}
            </span>
            <span class="badge badge-${sos_security.redact_medical_sms ? "ok" : "info"}">
              ${sos_security.redact_medical_sms ? "Medical SMS: Redacted" : "Medical SMS: Full ICE"}
            </span>
          </div>

          <div class="form-row">
            ${
              pinLocked
                ? `<input id="sec-current-pin" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="Current Safe-PIN (required to change policy)" />`
                : ""
            }
            <div class="grid-2" style="gap:0.5rem;">
              <input id="sec-safe-pin" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="${sos_security.has_safe_pin ? "New Safe-PIN (blank = keep)" : "Set Safe-PIN (4-8 digits)"}" />
              <input id="sec-duress-pin" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="${sos_security.has_duress_pin ? "New Duress PIN (blank = keep)" : "Optional Duress Trap PIN"}" />
            </div>
            <label class="item-row" style="justify-content:flex-start;cursor:pointer;margin-bottom:0;">
              <input id="sec-pin-lock" type="checkbox" ${pinLocked ? "checked" : ""} />
              <span><strong>Require Safe-PIN</strong> to Cancel SOS, Mark Safe, Unblock Threats, or Release Scam Safe-Hold</span>
            </label>
            <label class="item-row" style="justify-content:flex-start;cursor:pointer;margin-bottom:0;">
              <input id="sec-silent-default" type="checkbox" ${sos_security.silent_default ? "checked" : ""} />
              <span><strong>Covert Silent Mode by Default</strong> (no audible siren/voice on SOS trigger)</span>
            </label>
            <label class="item-row" style="justify-content:flex-start;cursor:pointer;margin-bottom:0;">
              <input id="sec-redact-med" type="checkbox" ${sos_security.redact_medical_sms ? "checked" : ""} />
              <span><strong>Medical Privacy Redaction</strong> (omit ABHA/conditions from SOS SMS; send GPS only)</span>
            </label>
            <div class="form-inline">
              <button id="btn-save-sos-sec" class="btn btn-primary" type="button">Save SOS Security Policy</button>
              ${
                sos_security.has_duress_pin
                  ? `<button id="btn-clear-duress" class="btn btn-outline" type="button">Clear Duress PIN</button>`
                  : ""
              }
            </div>
          </div>
          <div class="muted" style="font-size:0.82rem;">
            <strong>How Duress PIN works:</strong> If coerced to cancel SOS or dismiss a Scam warning, enter your <em>Duress PIN</em> instead of your Safe-PIN. The screen fakes clearing the alert while silently keeping a live <strong>COERCION ALERT</strong> active on Caregiver Monitor!
          </div>
        </section>

        <section class="card" style="border-top:4px solid var(--warn);">
          <div class="card-header">
            <div>
              <h2 class="card-title">Dead-Man's Safety Check-In Timer</h2>
              <div class="muted">Auto-triggers an SOS if you don't check in before the timer expires (suspicious call or solo travel).</div>
            </div>
            ${armedCheckin ? `<span id="deadman-countdown-readout" class="countdown-chip">--:--</span>` : `<span class="badge badge-info">Standby</span>`}
          </div>

          ${
            armedCheckin
              ? `<div class="alert-banner warn">
                  <div><strong>WATCH ACTIVE:</strong> ${esc(armedCheckin.label)}</div>
                  <div class="muted" style="margin:0.25rem 0 0.5rem;">Expires at ${esc(armedCheckin.expires_at.replace("T", " ").slice(0, 19))} UTC</div>
                  <div class="form-inline">
                    ${
                      pinLocked
                        ? `<input id="deadman-confirm-pin" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="Safe-PIN to Check In" style="width:170px;" />`
                        : ""
                    }
                    <button id="btn-confirm-deadman" class="btn btn-teal" data-ck-id="${armedCheckin.id}" type="button">I'm Safe — Check In Now</button>
                  </div>
                </div>`
              : `<div class="form-row">
                  <input id="deadman-label" class="input" placeholder="Activity label (e.g. Answering unknown bank call)" />
                  <div class="form-inline">
                    <button class="btn btn-outline" data-arm-sec="300" type="button">Arm 5 min</button>
                    <button class="btn btn-outline" data-arm-sec="900" type="button">Arm 15 min</button>
                    <button class="btn btn-outline" data-arm-sec="1800" type="button">Arm 30 min</button>
                    <button class="btn btn-warn" data-arm-sec="10" type="button">10s Security Test</button>
                  </div>
                </div>`
          }
        </section>

        <section class="card">
          <h2 class="card-title">Golden-Hour UPI Fraud Action Checklist (If Money Debited)</h2>
          <p class="muted">Act within the first 60–120 minutes to maximize bank/1930 fund freeze recovery:</p>
          <div id="upi-checklist" class="form-row" style="gap:0.45rem;">
            ${ghSteps
              .map(
                (step, i) => `
              <label class="item-row" style="justify-content:flex-start;cursor:pointer;margin-bottom:0;">
                <input type="checkbox" data-gh-step="${i}" ${savedGhSteps.includes(i) ? "checked" : ""} />
                <span>${esc(step)}</span>
              </label>
            `
              )
              .join("")}
          </div>
          <div class="form-inline" style="justify-content:space-between;margin-top:0.55rem;">
            <div id="gh-progress" class="muted" style="font-weight:700;">${savedGhSteps.length}/${ghSteps.length} Golden-Hour steps completed</div>
            <a href="tel:%23%23002%23" class="btn btn-outline">Dial ##002# Reset Call Forwarding</a>
          </div>
        </section>

        <section class="card">
          <h2 class="card-title">Senior "Safe or Trap?" Practice Simulator</h2>
          <p class="muted">Quick interactive training so elders recognize common traps before scammers call.</p>
          ${(scam_quiz || [])
            .map(
              (q) => `
            <div class="item-row" style="display:block;">
              <div style="font-weight:700;margin-bottom:0.4rem;">${esc(isHi ? q.hindi_prompt : q.prompt)}</div>
              <div class="form-inline">
                <button class="btn btn-outline" data-quiz-id="${q.id}" data-pick="SAFE" type="button">Safe</button>
                <button class="btn btn-danger" data-quiz-id="${q.id}" data-pick="SCAM" type="button">Trap / Scam</button>
              </div>
              <div id="quiz-ans-${q.id}" class="muted" style="margin-top:0.4rem;"></div>
            </div>
          `
            )
            .join("")}
        </section>

        <section class="card">
          <h2 class="card-title">${isHi ? "ऑफ़लाइन प्राथमिक चिकित्सा (First-Aid)" : "Offline-Cached First-Aid Protocols"}</h2>
          ${first_aid
            .map(
              (fa) => `
            <div class="item-row" style="display:block;">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.45rem;">
                <strong>${esc(isHi ? fa.hindi_title : fa.title)}</strong>
                <div class="form-inline">
                  <span class="badge badge-${fa.urgency === "CRITICAL" ? "critical" : "verify"}">${esc(fa.urgency)}</span>
                  <button class="chip-btn" data-read-fa="${fa.id}" type="button">Read Aloud</button>
                </div>
              </div>
              <ol style="margin:0;padding-left:1.2rem;font-size:0.89rem;">
                ${(isHi ? fa.hindi_steps : fa.steps).map((st) => `<li>${esc(st)}</li>`).join("")}
              </ol>
            </div>
          `
            )
            .join("")}
        </section>
      </div>
    </div>

    ${
      decoyCoverActive
        ? `<div id="decoy-cover-overlay" class="decoy-overlay no-print" role="dialog" aria-label="Daily Blood Pressure &amp; Wellness Guide">
            <div style="max-width:720px;margin:0 auto;">
              <div class="card">
                <span class="badge badge-ok">DAILY WELLNESS GUIDE</span>
                <h1 style="margin:0.4rem 0;">Healthy Blood Pressure &amp; Hydration Tips</h1>
                <p class="muted">Routine self-care checklist for seniors and families.</p>
                <ul>
                  <li>Measure resting blood pressure seated after 5 minutes of quiet rest.</li>
                  <li>Keep daily salt intake under 1 teaspoon (5g) and stay hydrated through the afternoon.</li>
                  <li>Take morning and evening medications with a glass of water at fixed times.</li>
                  <li>Keep a written diary of readings for your next outpatient check-up.</li>
                </ul>
                <button id="btn-exit-decoy" class="btn btn-outline" type="button">Close Wellness Guide</button>
              </div>
            </div>
          </div>`
        : ""
    }
  `;

  document.getElementById("btn-trigger-sos").addEventListener("click", () => ctx.openSosCountdown());
  document.getElementById("btn-silent-sos").addEventListener("click", () => {
    if (ctx.triggerSilentSos) ctx.triggerSilentSos();
  });
  document.getElementById("btn-siren-toggle").addEventListener("click", () => {
    if (ctx.toggleSiren) ctx.toggleSiren();
  });
  document.getElementById("btn-decoy-cover").addEventListener("click", () => {
    decoyCoverActive = true;
    renderRakshaView(container, bundle, ctx);
  });
  const exitDecoy = document.getElementById("btn-exit-decoy");
  if (exitDecoy) {
    exitDecoy.addEventListener("click", () => {
      decoyCoverActive = false;
      renderRakshaView(container, bundle, ctx);
    });
  }

  const copySos = document.getElementById("btn-copy-sos-sms");
  if (copySos && activeSos) {
    copySos.addEventListener("click", async () => {
      await navigator.clipboard?.writeText(activeSos.sms_payload).catch(() => {});
      ctx.toast("Emergency SOS SMS copied!");
    });
  }

  const resolveSos = document.getElementById("btn-resolve-sos");
  if (resolveSos) {
    resolveSos.addEventListener("click", async () => {
      const sid = Number(resolveSos.getAttribute("data-sos-id"));
      const pin = document.getElementById("sos-resolve-pin")?.value.trim() || "";
      try {
        const res = await apiRequest("/api/sos/resolve", {
          method: "POST",
          body: JSON.stringify({ id: sid, pin }),
        });
        if (res.duress_silent && ctx.maskSosId) {
          ctx.maskSosId(sid);
        }
        ctx.toast("SOS alert cleared.");
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  }

  // Dead-Man Check-In Timer ticker & bindings
  if (armedCheckin) {
    const readout = document.getElementById("deadman-countdown-readout");
    const targetMs = new Date(armedCheckin.expires_at).getTime();
    let evaluated = false;
    const updateTick = () => {
      const rem = targetMs - Date.now();
      if (readout) readout.textContent = formatCountdown(rem);
      if (rem <= 0 && !evaluated) {
        evaluated = true;
        clearInterval(deadmanInterval);
        deadmanInterval = null;
        apiRequest("/api/sos/checkin-evaluate", { method: "POST", body: "{}" })
          .then(() => {
            ctx.toast("Safety Check-In Timer expired — SOS triggered!");
            return ctx.refresh();
          })
          .catch(() => {});
      }
    };
    updateTick();
    deadmanInterval = setInterval(updateTick, 1000);

    const confirmBtn = document.getElementById("btn-confirm-deadman");
    if (confirmBtn) {
      confirmBtn.addEventListener("click", async () => {
        const cid = Number(confirmBtn.getAttribute("data-ck-id"));
        const pin = document.getElementById("deadman-confirm-pin")?.value.trim() || "";
        try {
          const res = await apiRequest("/api/sos/checkin-confirm", {
            method: "POST",
            body: JSON.stringify({ id: cid, pin }),
          });
          if (res.duress_silent && res.sos_id && ctx.maskSosId) {
            ctx.maskSosId(res.sos_id);
          }
          ctx.toast("Check-in confirmed safe!");
          await ctx.refresh();
        } catch (err) {
          ctx.toast(err.message);
        }
      });
    }
  } else {
    container.querySelectorAll("[data-arm-sec]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const dur = Number(btn.getAttribute("data-arm-sec"));
        const label = document.getElementById("deadman-label")?.value.trim() || "Safety Check-In Watch";
        try {
          await apiRequest("/api/sos/checkin-timer", {
            method: "POST",
            body: JSON.stringify({ label, duration_seconds: dur }),
          });
          ctx.toast(`Safety timer armed for ${dur < 60 ? `${dur}s` : `${Math.round(dur / 60)}m`}!`);
          await ctx.refresh();
        } catch (err) {
          ctx.toast(err.message);
        }
      });
    });
  }

  // SOS Security Vault Policy save
  document.getElementById("btn-save-sos-sec").addEventListener("click", async () => {
    const payload = {
      current_pin: document.getElementById("sec-current-pin")?.value.trim() || "",
      safe_pin: document.getElementById("sec-safe-pin")?.value.trim() || "",
      duress_pin: document.getElementById("sec-duress-pin")?.value.trim() || "",
      pin_lock_enabled: Boolean(document.getElementById("sec-pin-lock")?.checked),
      silent_default: Boolean(document.getElementById("sec-silent-default")?.checked),
      redact_medical_sms: Boolean(document.getElementById("sec-redact-med")?.checked),
    };
    try {
      const res = await apiRequest("/api/sos/security", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      ctx.toast(res.message || "SOS Security Policy saved!");
      await ctx.refresh();
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  const clearDuressBtn = document.getElementById("btn-clear-duress");
  if (clearDuressBtn) {
    clearDuressBtn.addEventListener("click", async () => {
      try {
        await apiRequest("/api/sos/security", {
          method: "POST",
          body: JSON.stringify({
            current_pin: document.getElementById("sec-current-pin")?.value.trim() || "",
            clear_duress: true,
          }),
        });
        ctx.toast("Duress PIN cleared.");
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  }

  // Blocklist add & remove
  document.getElementById("btn-add-blocklist").addEventListener("click", async () => {
    const indicator_type = document.getElementById("bl-type").value;
    const indicator_value = document.getElementById("bl-value").value.trim();
    const reason = document.getElementById("bl-reason").value.trim();
    if (!indicator_value) {
      ctx.toast("Enter a phone number, domain, UPI ID, or filename to block.");
      return;
    }
    try {
      await apiRequest("/api/scams/blocklist", {
        method: "POST",
        body: JSON.stringify({ indicator_type, indicator_value, reason }),
      });
      ctx.toast("Threat indicator quarantined to blocklist!");
      await ctx.refresh();
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  container.querySelectorAll("[data-remove-bl]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.getAttribute("data-remove-bl"));
      let pin = "";
      if (pinLocked) {
        pin = window.prompt("Enter Family Safe-PIN to unblock indicator:") || "";
        if (!pin) return;
      }
      try {
        await apiRequest("/api/scams/blocklist/remove", {
          method: "POST",
          body: JSON.stringify({ id, pin }),
        });
        ctx.toast("Removed from blocklist.");
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });

  let screenshotPreview = "";
  document.getElementById("rc-shot-file").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    try {
      screenshotPreview = await compressPreview(f);
      document.getElementById("rc-input-type").value = "Screenshot Notice";
      ctx.toast("Screenshot attached — run classifier now!");
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  const textEl = document.getElementById("rc-scam-text");
  const urlEl = document.getElementById("rc-url-input");
  const typeEl = document.getElementById("rc-input-type");

  document.getElementById("btn-scam-mic").addEventListener("click", () => {
    startVoiceInput(
      (txt) => {
        textEl.value = txt;
        ctx.toast("Voice captured!");
      },
      (msg) => ctx.toast(msg)
    );
  });

  const presets = {
    digital_arrest: {
      type: "Phone Call Script",
      url: "",
      text: "CBI Customs Officer calling: Drugs parcel seized in your Aadhaar name! Stay on the call, do not tell family, install AnyDesk and transfer verification deposit immediately.",
    },
    abha: {
      type: "WhatsApp / SMS",
      url: "http://abha-kyc-update.xyz/verify",
      text: "Ayushman ABHA Health Card suspended today! Enter OTP and bank PIN within 1 hour at http://abha-kyc-update.xyz/verify",
    },
    ussd_hijack: {
      type: "Phone Call Script",
      url: "",
      text: "Courier delivery blocked: Please dial *401*9876543210# from your keypad immediately to confirm your address.",
    },
    voice_clone: {
      type: "WhatsApp / SMS",
      url: "",
      text: "Papa I lost my phone in an accident, calling from friend number, don't call my old number! Send Rs 18,000 urgently via UPI.",
    },
    safe: {
      type: "WhatsApp / SMS",
      url: "",
      text: "District Civil Hospital reminder: Your cardiology follow-up is scheduled tomorrow at 10:00 AM at Room 14.",
    },
  };

  container.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = presets[btn.getAttribute("data-preset")];
      typeEl.value = p.type;
      urlEl.value = p.url;
      textEl.value = p.text;
    });
  });

  // UPI QR / Handle Auditor bindings
  const upiInp = document.getElementById("upi-audit-input");
  const upiCtx = document.getElementById("upi-audit-ctx");
  const runUpiAudit = async () => {
    const upi_input = upiInp.value.trim();
    if (!upi_input) return;
    try {
      const res = await apiRequest("/api/scams/inspect-upi", {
        method: "POST",
        body: JSON.stringify({ upi_input, context: upiCtx.value.trim() }),
      });
      const tone = res.verdict === "Scam" ? "danger" : res.verdict === "Verify" ? "warn" : "ok";
      const targetBlock = res.vpa || upi_input;
      document.getElementById("upi-audit-result").innerHTML = `
        <div class="alert-banner ${tone}">
          <strong>${esc(res.verdict.toUpperCase())} (${esc(res.risk_score)}/100)</strong> — ${esc(isHi ? res.hindi_explanation : res.plain_explanation)}
          <div class="muted" style="margin-top:0.25rem;">
            ${res.vpa ? `VPA: <code>${esc(res.vpa)}</code> ` : ""}
            ${res.payee_name ? `• Payee: <strong>${esc(res.payee_name)}</strong> ` : ""}
            ${res.amount ? `• Amount: <strong>INR ${esc(res.amount)}</strong>` : ""}
          </div>
          <div class="muted" style="margin-top:0.2rem;">Signals: ${res.indicators.map(esc).join(" • ")}</div>
          ${
            res.verdict !== "Likely Safe"
              ? `<div style="margin-top:0.45rem;">
                  <button class="btn btn-dark" id="btn-block-upi-hit" type="button">Block UPI ID (${esc(targetBlock)})</button>
                </div>`
              : ""
          }
        </div>
      `;
      const blkBtn = document.getElementById("btn-block-upi-hit");
      if (blkBtn) {
        blkBtn.addEventListener("click", async () => {
          await apiRequest("/api/scams/blocklist", {
            method: "POST",
            body: JSON.stringify({ indicator_type: "UPI ID", indicator_value: targetBlock, reason: res.indicators[0] || "UPI Scam" }),
          });
          ctx.toast(`Blocked ${targetBlock}!`);
          await ctx.refresh();
        });
      }
      speakText(isHi ? res.hindi_explanation : res.plain_explanation, isHi ? "hi-IN" : "en-IN");
    } catch (err) {
      ctx.toast(err.message);
    }
  };
  document.getElementById("btn-audit-upi").addEventListener("click", runUpiAudit);
  const upiPresets = {
    tamper: {
      uri: "upi://pay?pa=kyc-verify@ybl&pn=SBI%20Verification&am=49999&tn=Rs%201%20KYC%20Test",
      msg: "Pay Rs 1 to verify KYC",
    },
    collect: {
      uri: "refund.care@okaxis",
      msg: "Enter UPI PIN to receive cashback refund",
    },
  };
  container.querySelectorAll("[data-upi-preset]").forEach((b) => {
    b.addEventListener("click", () => {
      const p = upiPresets[b.getAttribute("data-upi-preset")];
      upiInp.value = p.uri;
      upiCtx.value = p.msg;
      runUpiAudit();
    });
  });

  // Caller & APK guard bindings
  const callerInput = document.getElementById("caller-apk-input");
  const runCallerApk = async () => {
    const identifier = callerInput.value.trim();
    if (!identifier) return;
    try {
      const res = await apiRequest("/api/scams/check-caller-apk", {
        method: "POST",
        body: JSON.stringify({ identifier }),
      });
      const tone = res.verdict === "Scam" ? "danger" : res.verdict === "Verify" ? "warn" : "ok";
      document.getElementById("caller-apk-result").innerHTML = `
        <div class="alert-banner ${tone}">
          <strong>${esc(res.verdict.toUpperCase())} (${esc(res.risk_score)}/100)</strong> — ${esc(isHi ? res.hindi_explanation : res.plain_explanation)}
          <div class="muted" style="margin-top:0.25rem;">Signals: ${res.indicators.map(esc).join(" • ")}</div>
          ${
            res.verdict !== "Likely Safe"
              ? `<div class="form-inline" style="margin-top:0.45rem;">
                  <button class="btn btn-dark" id="btn-block-caller-hit" type="button">Block / Quarantine (${esc(identifier)})</button>
                  ${
                    identifier.includes("*401*") || identifier.includes("**21*")
                      ? `<a class="btn btn-outline" href="tel:%23%23002%23">Dial ##002# Cancel Forwarding</a>`
                      : ""
                  }
                </div>`
              : ""
          }
        </div>
      `;
      const blkCaller = document.getElementById("btn-block-caller-hit");
      if (blkCaller) {
        blkCaller.addEventListener("click", async () => {
          const iType = /\.(apk|exe|bat|scr)$/i.test(identifier) ? "APK / File" : "Phone Number";
          await apiRequest("/api/scams/blocklist", {
            method: "POST",
            body: JSON.stringify({ indicator_type: iType, indicator_value: identifier, reason: res.indicators[0] || "Blocked by Caller/APK Guard" }),
          });
          ctx.toast(`Quarantined ${identifier}!`);
          await ctx.refresh();
        });
      }
      speakText(isHi ? res.hindi_explanation : res.plain_explanation, isHi ? "hi-IN" : "en-IN");
    } catch (err) {
      ctx.toast(err.message);
    }
  };
  document.getElementById("btn-check-caller").addEventListener("click", runCallerApk);
  container.querySelectorAll("[data-capk]").forEach((b) => {
    b.addEventListener("click", () => {
      callerInput.value = b.getAttribute("data-capk");
      runCallerApk();
    });
  });

  // Golden hour checklist persisted counter
  container.querySelectorAll("[data-gh-step]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const checkedIndices = Array.from(container.querySelectorAll("[data-gh-step]:checked")).map((el) =>
        Number(el.getAttribute("data-gh-step"))
      );
      try {
        localStorage.setItem(ghKey, JSON.stringify(checkedIndices));
      } catch {}
      document.getElementById("gh-progress").textContent = `${checkedIndices.length}/${ghSteps.length} Golden-Hour steps completed`;
    });
  });

  // Senior scam quiz bindings
  container.querySelectorAll("[data-quiz-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const qid = btn.getAttribute("data-quiz-id");
      const pick = btn.getAttribute("data-pick");
      const q = (scam_quiz || []).find((x) => x.id === qid);
      if (!q) return;
      const correct = pick === q.answer;
      document.getElementById(`quiz-ans-${qid}`).innerHTML = `
        <span class="badge badge-${correct ? "ok" : "scam"}">${correct ? "Correct" : "Watch Out"}</span>
        ${esc(q.lesson)}
      `;
      speakText(q.lesson);
    });
  });

  const bindScanActions = (rootEl) => {
    const copyBtn = rootEl.querySelector("[data-copy-1930]");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        await navigator.clipboard?.writeText(copyBtn.getAttribute("data-copy-1930")).catch(() => {});
        ctx.toast("1930 Incident Draft copied to clipboard!");
      });
    }
    const printBtn = rootEl.querySelector("[data-print-1930]");
    if (printBtn) {
      printBtn.addEventListener("click", () => window.print());
    }
    const markBtn = rootEl.querySelector("[data-mark-1930]");
    if (markBtn) {
      markBtn.addEventListener("click", async () => {
        const sid = Number(markBtn.getAttribute("data-mark-1930"));
        const ackEl = rootEl.querySelector(`#ack-input-${sid}`);
        const utrEl = rootEl.querySelector(`#utr-input-${sid}`);
        await apiRequest("/api/scams/report1930", {
          method: "POST",
          body: JSON.stringify({
            id: sid,
            ack_number: ackEl ? ackEl.value.trim() : "",
            upi_utr: utrEl ? utrEl.value.trim() : "",
          }),
        });
        ctx.toast("1930 Report & Acknowledgement saved!");
        await ctx.refresh();
      });
    }
    const quarantineBtn = rootEl.querySelector("[data-quarantine-scan]");
    if (quarantineBtn) {
      quarantineBtn.addEventListener("click", async () => {
        const rawVal = quarantineBtn.getAttribute("data-quarantine-scan");
        const iType = quarantineBtn.getAttribute("data-q-type") || "Domain / URL";
        if (!rawVal) return;
        await apiRequest("/api/scams/blocklist", {
          method: "POST",
          body: JSON.stringify({
            indicator_type: iType,
            indicator_value: rawVal,
            reason: "Quarantined from Raksha Scam Shield",
          }),
        });
        ctx.toast(`Blocked ${rawVal} permanently!`);
        await ctx.refresh();
      });
    }
    const alertCareBtn = rootEl.querySelector("[data-alert-caregiver]");
    if (alertCareBtn) {
      alertCareBtn.addEventListener("click", async () => {
        const msg = alertCareBtn.getAttribute("data-alert-caregiver");
        await navigator.clipboard?.writeText(msg).catch(() => {});
        ctx.toast("Family Safe-Hold alert copied to share with Caregiver!");
      });
    }
    const releaseHoldBtn = rootEl.querySelector("[data-release-hold]");
    if (releaseHoldBtn) {
      releaseHoldBtn.addEventListener("click", async () => {
        const sid = Number(releaseHoldBtn.getAttribute("data-release-hold"));
        const pin = rootEl.querySelector(`#hold-pin-${sid}`)?.value.trim() || "";
        try {
          const res = await apiRequest("/api/scams/release-hold", {
            method: "POST",
            body: JSON.stringify({ id: sid, pin }),
          });
          if (res.duress_silent && ctx.maskHoldId) {
            ctx.maskHoldId(sid);
          }
          ctx.toast("Safe-Hold cooldown reviewed & cleared.");
          await ctx.refresh();
        } catch (err) {
          ctx.toast(err.message);
        }
      });
    }
  };
  bindScanActions(container);

  document.getElementById("btn-run-classify").addEventListener("click", async () => {
    const content = textEl.value.trim();
    const url = urlEl.value.trim();
    if (!content && !url) return;
    try {
      const res = await apiRequest("/api/scams/classify", {
        method: "POST",
        body: JSON.stringify({
          input_type: typeEl.value,
          content: content || url,
          url,
          screenshot_preview: screenshotPreview,
        }),
      });
      const out = document.getElementById("scam-live-result");
      out.innerHTML = renderScanCardHtml(res, isHi, pinLocked, maskedHolds);
      bindScanActions(out);
      speakText(isHi ? res.hindi_explanation : res.plain_explanation, isHi ? "hi-IN" : "en-IN");
      await ctx.refresh({ skipRender: true });
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  container.querySelectorAll("[data-read-fa]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = first_aid.find((f) => f.id === btn.getAttribute("data-read-fa"));
      if (!item) return;
      const lines = isHi ? [item.hindi_title, ...item.hindi_steps] : [item.title, ...item.steps];
      speakText(lines.join(". "), isHi ? "hi-IN" : "en-IN");
    });
  });
}

function renderScanCardHtml(scan, isHi, pinLocked = false, maskedHolds = []) {
  const tone = scan.verdict === "Scam" ? "danger" : scan.verdict === "Verify" ? "warn" : "ok";
  const badgeClass = scan.verdict === "Scam" ? "scam" : scan.verdict === "Verify" ? "verify" : "safe";
  const showSafeHold = Boolean(scan.safe_hold_locked) && !maskedHolds.includes(scan.id);
  const blockTarget = scan.extracted_url || "";

  return `
    <div class="alert-banner ${tone}" style="margin-top:0.9rem;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
        <div style="flex:1;min-width:220px;">
          <span class="badge badge-${badgeClass}">${esc(scan.verdict)}</span>
          ${scan.case_id ? `<span class="badge badge-info" style="margin-left:0.35rem;">Case ${esc(scan.case_id)}</span>` : ""}
          ${scan.evidence_hash ? `<span class="badge badge-ok" style="margin-left:0.35rem;">Seal: ${esc(scan.evidence_hash.slice(0, 10))}</span>` : ""}
          <div style="font-weight:800;margin:0.4rem 0;">${esc(isHi ? scan.hindi_explanation : scan.plain_explanation)}</div>
          <div class="muted">${esc(isHi ? scan.plain_explanation : scan.hindi_explanation)}</div>
          <div class="muted" style="margin-top:0.35rem;"><strong>Signals:</strong> ${scan.indicators.map(esc).join(" • ")}</div>
        </div>
        <div>${scamMeterSvg(scan.risk_score, scan.verdict)}</div>
      </div>

      ${
        scan.screenshot_preview
          ? `<div style="margin-top:0.5rem;"><img src="${scan.screenshot_preview}" alt="Uploaded screenshot" style="max-height:110px;border-radius:8px;border:1px solid var(--border);"/></div>`
          : ""
      }

      ${
        showSafeHold
          ? `<div class="security-subcard no-print">
              <div style="font-weight:800;color:var(--danger);margin-bottom:0.25rem;">24-HOUR FAMILY COOLDOWN / SAFE-HOLD LOCKED</div>
              <div class="muted" style="font-size:0.84rem;margin-bottom:0.5rem;">Do NOT transfer funds or reply until your Family Caregiver verifies.</div>
              <div class="form-inline">
                <button class="btn btn-primary" data-alert-caregiver="${esc(`SAFE-HOLD ALERT (${scan.case_id || "RKS"}): Risk ${scan.risk_score}/100. Check before any payment! ${scan.extracted_url || scan.content.slice(0, 100)}`)}" type="button">Copy Caregiver Alert</button>
                ${
                  blockTarget
                    ? `<button class="btn btn-dark" data-quarantine-scan="${esc(blockTarget)}" data-q-type="Domain / URL" type="button">Quarantine Link</button>`
                    : ""
                }
                ${
                  pinLocked
                    ? `<input id="hold-pin-${scan.id}" class="input" type="password" inputmode="numeric" maxlength="8" placeholder="Guardian Safe-PIN" style="width:155px;" />`
                    : ""
                }
                <button class="btn btn-outline" data-release-hold="${scan.id}" type="button">Release Safe-Hold</button>
              </div>
            </div>`
          : ""
      }

      ${
        scan.verdict !== "Likely Safe"
          ? `<div style="margin-top:0.65rem;padding-top:0.65rem;border-top:1px dashed var(--border);">
              <div class="muted" style="font-weight:700;">1930 Golden-Hour &amp; Chakshu Incident Evidence Dossier:</div>
              <div style="font-size:0.84rem;margin:0.25rem 0;"><code>${esc(scan.report_1930_summary)}</code></div>
              <div class="grid-2 no-print" style="gap:0.5rem;margin-top:0.45rem;">
                <input id="utr-input-${scan.id}" class="input" placeholder="UPI UTR # (optional)" value="${esc(scan.upi_utr || "")}" />
                <input id="ack-input-${scan.id}" class="input" placeholder="cybercrime.gov.in ACK # (optional)" value="${esc(scan.cyber_ack_number || "")}" />
              </div>
              <div class="form-inline no-print" style="margin-top:0.45rem;">
                <button class="btn btn-outline" data-copy-1930="${esc(scan.report_1930_summary)}" type="button">Copy 1930 Report</button>
                <button class="btn btn-outline" data-print-1930="1" type="button">Print Dossier PDF</button>
                <button class="btn btn-danger" data-mark-1930="${scan.id}" type="button">
                  ${scan.reported_1930 ? "Reported to 1930 ✓" : "Save 1930 Filing & ACK #"}
                </button>
              </div>
            </div>`
          : ""
      }
    </div>
  `;
}
