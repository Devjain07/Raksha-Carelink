import { apiRequest, esc } from "./api.js";
import { scamMeterSvg } from "./graphics.js";
import { speakText, startVoiceInput } from "./voice.js";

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

export function renderRakshaView(container, bundle, ctx) {
  const { profile, scam_scans, sos_events, first_aid, scam_quiz } = bundle;
  const activeSos = sos_events.find((s) => s.active === 1);
  const isHi = ctx.lang === "hi";
  const latestScan = scam_scans[0] || null;

  container.innerHTML = `
    <section class="sos-banner no-print">
      <div>
        <div style="font-size:0.8rem;font-weight:800;letter-spacing:0.05em;">OFFLINE-FIRST EMERGENCY &amp; 112 / 108 / 1930 DIALERS</div>
        <h1 style="margin:0.2rem 0 0;font-size:1.55rem;">
          ${isHi ? "आपातकालीन SOS और साइबर सुरक्षा" : "Raksha Offline SOS, Caller/APK Guard & Scam Defense"}
        </h1>
        <div style="opacity:0.93;">
          ${isHi ? "5-सेकंड कैंसल • नकली कॉल व .apk जांच • 1930 गोल्डन-आवर किट" : "5s Cancel Countdown • Caller & .apk Sideload Shield • 1930 Golden-Hour Checklist"}
        </div>
      </div>
      <div class="form-inline">
        <a href="tel:112" class="btn btn-outline btn-lg" style="color:#b91c1c;background:#fff;">Call 112</a>
        <a href="tel:108" class="btn btn-outline btn-lg" style="color:#0f766e;background:#fff;">Call 108 Amb</a>
        <a href="tel:1930" class="btn btn-outline btn-lg" style="color:#1e3a8a;background:#fff;">Call 1930 Cyber</a>
        <button id="btn-trigger-sos" class="btn btn-lg" style="background:#0f172a;color:#fff;" type="button">
          ${isHi ? "आपातकालीन SOS भेजें" : "TRIGGER 5s SOS"}
        </button>
      </div>
    </section>

    ${
      activeSos
        ? `<div class="alert-banner danger no-print">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
              <div>
                <strong>ACTIVE SOS ALERT (${esc(activeSos.created_at.replace("T", " ").slice(0, 16))} UTC)</strong>
                <div style="margin:0.3rem 0;">Offline SMS Ready to Send: <code>${esc(activeSos.sms_payload)}</code></div>
              </div>
              <div class="form-inline">
                <button id="btn-copy-sos-sms" class="btn btn-outline" type="button">Copy SOS SMS</button>
                <button id="btn-resolve-sos" class="btn btn-danger" data-sos-id="${activeSos.id}" type="button">Mark Safe / Resolve</button>
              </div>
            </div>
          </div>`
        : ""
    }

    <div class="grid-2">
      <section class="card">
        <div class="card-header no-print">
          <div>
            <h2 class="card-title">${isHi ? "संदिग्ध संदेश, लिंक या स्क्रीनशॉट जांचें" : "3-Tier Scam Classifier & Civic Action Case (RKS-*)"}</h2>
            <div class="muted">Classifies threats into <strong>Likely Safe</strong>, <strong>Verify</strong>, or <strong>Scam</strong> + builds 1930 evidence dossier</div>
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
            </select>
            <input id="rc-url-input" class="input" placeholder="Optional URL (e.g. http://sbi-kyc.xyz)" />
          </div>

          <textarea id="rc-scam-text" class="textarea" placeholder="Paste WhatsApp forward, call transcript, or text from a suspicious screenshot..."></textarea>

          <label class="muted" style="font-weight:700;">Optional Suspicious Screenshot Upload:
            <input id="rc-shot-file" class="input" type="file" accept="image/*" style="margin-top:0.3rem;" />
          </label>

          <div class="form-inline">
            <button id="btn-run-classify" class="btn btn-primary btn-lg" type="button">Classify Safety Now</button>
            <button class="chip-btn" data-preset="digital_arrest" type="button">Digital Arrest Scam</button>
            <button class="chip-btn" data-preset="abha" type="button">Fake ABHA Link</button>
            <button class="chip-btn" data-preset="safe" type="button">Safe Clinic SMS</button>
          </div>
        </div>

        <div id="scam-live-result">
          ${latestScan ? renderScanCardHtml(latestScan, isHi) : ""}
        </div>

        <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" class="no-print" />
        <h3 class="card-title no-print" style="font-size:1rem;">Remote Caller, SMS Header &amp; Anti-APK Guard</h3>
        <p class="muted no-print">Screen unknown international/spoof numbers, TRAI SMS headers (<code>AD-SBIINB-S</code>), or dangerous WhatsApp <code>.apk</code> files.</p>
        <div class="form-row no-print">
          <div class="form-inline">
            <input id="caller-apk-input" class="input" style="flex:1;" placeholder="e.g. +92-300-1122334, RTO_eChallan.apk, or AD-SBIINB-S" />
            <button id="btn-check-caller" class="btn btn-teal" type="button">Check Caller / APK</button>
          </div>
          <div class="form-inline">
            <button class="chip-btn" data-capk="RTO_eChallan_Update.apk" type="button">Try Malicious .apk</button>
            <button class="chip-btn" data-capk="+92-312-9988776" type="button">Try Foreign Police Spoof</button>
            <button class="chip-btn" data-capk="AD-SBIINB-S" type="button">Try Verified -S Header</button>
          </div>
          <div id="caller-apk-result"></div>
        </div>
      </section>

      <div class="no-print">
        <section class="card">
          <h2 class="card-title">Golden-Hour UPI Fraud Action Checklist (If Money Debited)</h2>
          <p class="muted">Act within the first 60–120 minutes to maximize bank/1930 fund freeze recovery:</p>
          <div id="upi-checklist" class="form-row" style="gap:0.45rem;">
            ${[
              "1. Disconnect the scammer's call immediately & turn off screen-sharing / uninstall AnyDesk.",
              "2. Capture screenshots of chat, scammer UPI ID/QR, and transaction UTR number.",
              "3. Freeze UPI / NetBanking / Debit card via your bank's official app or toll-free line.",
              "4. Call 1930 immediately with UTR, exact rupee amount, date/time, and bank account.",
              "5. File ticket on cybercrime.gov.in and record the Acknowledgement Number below.",
            ]
              .map(
                (step, i) => `
              <label class="item-row" style="justify-content:flex-start;cursor:pointer;margin-bottom:0;">
                <input type="checkbox" data-gh-step="${i}" />
                <span>${esc(step)}</span>
              </label>
            `
              )
              .join("")}
          </div>
          <div id="gh-progress" class="muted" style="margin-top:0.5rem;font-weight:700;">0/5 Golden-Hour steps checked</div>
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
  `;

  document.getElementById("btn-trigger-sos").addEventListener("click", () => ctx.openSosCountdown());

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
      await apiRequest("/api/sos/resolve", {
        method: "POST",
        body: JSON.stringify({ id: Number(resolveSos.getAttribute("data-sos-id")) }),
      });
      ctx.toast("SOS alert cleared.");
      await ctx.refresh();
    });
  }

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

  // Caller & APK guard bindings
  const callerInput = document.getElementById("caller-apk-input");
  const runCallerApk = async () => {
    const identifier = callerInput.value.trim();
    if (!identifier) return;
    const res = await apiRequest("/api/scams/check-caller-apk", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    });
    const tone = res.verdict === "Scam" ? "danger" : res.verdict === "Verify" ? "warn" : "ok";
    document.getElementById("caller-apk-result").innerHTML = `
      <div class="alert-banner ${tone}">
        <strong>${esc(res.verdict.toUpperCase())} (${esc(res.risk_score)}/100)</strong> — ${esc(isHi ? res.hindi_explanation : res.plain_explanation)}
        <div class="muted" style="margin-top:0.25rem;">Signals: ${res.indicators.map(esc).join(" • ")}</div>
      </div>
    `;
    speakText(isHi ? res.hindi_explanation : res.plain_explanation, isHi ? "hi-IN" : "en-IN");
  };
  document.getElementById("btn-check-caller").addEventListener("click", runCallerApk);
  container.querySelectorAll("[data-capk]").forEach((b) => {
    b.addEventListener("click", () => {
      callerInput.value = b.getAttribute("data-capk");
      runCallerApk();
    });
  });

  // Golden hour checklist counter
  container.querySelectorAll("[data-gh-step]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const checked = container.querySelectorAll("[data-gh-step]:checked").length;
      document.getElementById("gh-progress").textContent = `${checked}/5 Golden-Hour steps completed`;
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
      out.innerHTML = renderScanCardHtml(res, isHi);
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

function renderScanCardHtml(scan, isHi) {
  const tone = scan.verdict === "Scam" ? "danger" : scan.verdict === "Verify" ? "warn" : "ok";
  const badgeClass = scan.verdict === "Scam" ? "scam" : scan.verdict === "Verify" ? "verify" : "safe";
  return `
    <div class="alert-banner ${tone}" style="margin-top:0.9rem;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
        <div style="flex:1;min-width:220px;">
          <span class="badge badge-${badgeClass}">${esc(scan.verdict)}</span>
          ${scan.case_id ? `<span class="badge badge-info" style="margin-left:0.35rem;">Case ${esc(scan.case_id)}</span>` : ""}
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
