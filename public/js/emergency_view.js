import { apiRequest, esc, loadIceQrSvg } from "./api.js";

function buildIceSummaryText(profile, plan, vitalsLatest, activeMeds, stoppedMeds) {
  const lines = [
    `OFFLINE EMERGENCY MEDICAL CARD (ABDM I.C.E.)`,
    `Patient: ${profile.full_name} (${profile.age} yrs, ${profile.gender})`,
    `Blood Group: ${profile.blood_group} | ABHA ID: ${profile.abha_id || "Pending"}`,
    `Location: ${profile.village_or_city || "India"}`,
    `SEVERE ALLERGIES: ${(profile.allergies || []).length ? profile.allergies.join(", ") : "None reported"}`,
    `Conditions: ${(profile.chronic_conditions || []).length ? profile.chronic_conditions.join(", ") : "None reported"}`,
  ];
  if (plan?.diagnosis) {
    lines.push(`Recent Diagnosis (${plan.discharge_hospital || "Hospital"}): ${plan.diagnosis}`);
  }
  if (activeMeds.length) {
    lines.push(`Active Medications: ${activeMeds.map((m) => `${m.name} (${m.slot})`).join("; ")}`);
  }
  if (stoppedMeds.length) {
    lines.push(`DO NOT GIVE (Stopped): ${stoppedMeds.map((m) => `${m.name}${m.instruction ? ` - ${m.instruction}` : ""}`).join("; ")}`);
  }
  if (vitalsLatest) {
    lines.push(
      `Latest Vitals (${vitalsLatest.recorded_at}): BP ${vitalsLatest.systolic}/${vitalsLatest.diastolic} mmHg, SpO2 ${vitalsLatest.spo2}%, Sugar ${vitalsLatest.sugar} mg/dL, Zone ${vitalsLatest.escalation_zone}`
    );
  }
  if (profile.emergency_note) {
    lines.push(`EMS Note: ${profile.emergency_note}`);
  }
  if ((profile.trusted_contacts || []).length) {
    lines.push(
      `ICE Contacts: ${profile.trusted_contacts.map((c) => `${c.name} (${c.relation}) ${c.phone}`).join(" | ")}`
    );
  }
  return lines.join("\n");
}

export async function renderEmergencyView(container, bundle, ctx) {
  const { profile, referrals = [], recovery_plans = [], recovery_vitals = [], fhir_sample } = bundle;
  const iceQr = await loadIceQrSvg();
  const activeFhirJson = JSON.stringify(fhir_sample || {}, null, 2);

  const latestPlan = recovery_plans[0] || null;
  const allMeds = latestPlan?.medications || [];
  const activeMeds = allMeds.filter(
    (m) => String(m.slot || "").toUpperCase() !== "STOPPED" && String(m.reconcile || "").toUpperCase() !== "DISCONTINUED"
  );
  const stoppedMeds = allMeds.filter(
    (m) => String(m.slot || "").toUpperCase() === "STOPPED" || String(m.reconcile || "").toUpperCase() === "DISCONTINUED"
  );
  const vitalsLatest = recovery_vitals.length ? recovery_vitals[recovery_vitals.length - 1] : null;
  const zoneClass = vitalsLatest?.escalation_zone === "RED" ? "badge-red" : vitalsLatest?.escalation_zone === "YELLOW" ? "badge-yellow" : "badge-green";
  const contacts = profile.trusted_contacts || [];
  const allergies = profile.allergies || [];
  const conditions = profile.chronic_conditions || [];
  const primaryContact = contacts[0] || null;

  container.innerHTML = `
    <section id="ice-full-card" class="card ice-sheet">
      <div class="ice-ems-header">
        <div>
          <div class="ice-ems-kicker">STAR OF LIFE • OFFLINE PARAMEDIC I.C.E. MEDICAL RECORD (ABDM COMPATIBLE)</div>
          <h1 class="ice-patient-name">${esc(profile.full_name)} <span class="ice-demo-meta">• ${esc(profile.age)} yrs • ${esc(profile.gender)}</span></h1>
          <div class="ice-id-strip">
            <span>ABHA: <code>${esc(profile.abha_id || "NOT ASSIGNED")}</code></span>
            <span>Location: <strong>${esc(profile.village_or_city || "India")}</strong></span>
            <span>Vault: <code>${esc(bundle.workspace_id)}</code></span>
            <span>Last Sync: <strong>${esc(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</strong></span>
          </div>
        </div>
        <div class="ice-blood-cluster">
          <div class="ice-blood-pill">BLOOD: ${esc(profile.blood_group || "Unknown")}</div>
          ${
            vitalsLatest
              ? `<span class="badge ${zoneClass}">Clinical Zone: ${esc(vitalsLatest.escalation_zone)}</span>`
              : `<span class="badge badge-info">Offline Cache Verified</span>`
          }
        </div>
      </div>

      <div class="ice-critical-strip">
        <div>
          <div class="ice-critical-title">CRITICAL PARAMEDIC ALERT — SEVERE ALLERGIES</div>
          <div class="ice-critical-val">${allergies.length ? allergies.map(esc).join("  •  ") : "No known drug allergies recorded (verify verbally if conscious)"}</div>
        </div>
        ${
          stoppedMeds.length
            ? `<div class="ice-contra-box">
                <div class="ice-critical-title">DO NOT ADMINISTER (STOPPED / CONTRAINDICATED)</div>
                <div class="ice-critical-val">${stoppedMeds.map((m) => `${esc(m.name)}${m.instruction ? ` (${esc(m.instruction)})` : ""}`).join(" • ")}</div>
              </div>`
            : ""
        }
      </div>

      <div class="grid-2" style="margin-top:0.85rem;align-items:start;">
        <div style="display:grid;gap:0.75rem;">
          <div class="card ice-subcard">
            <h3 class="card-title">1. Conditions, Recent Diagnosis &amp; EMS Note</h3>
            <p style="margin:0.3rem 0;"><strong>Chronic Conditions:</strong> ${conditions.length ? conditions.map(esc).join(", ") : "None listed"}</p>
            ${
              latestPlan
                ? `<p style="margin:0.3rem 0;"><strong>Discharge Diagnosis:</strong> ${esc(latestPlan.diagnosis)} <em>(${esc(latestPlan.discharge_hospital)}, follow-up ${esc(latestPlan.follow_up_date)})</em></p>`
                : ""
            }
            <p style="margin:0.3rem 0 0;"><strong>Paramedic Care Note:</strong> ${esc(profile.emergency_note || "Keep airway clear; contact primary ICE family member immediately.")}</p>
          </div>

          <div class="card ice-subcard">
            <h3 class="card-title">2. Active Medications &amp; Dosing Slots</h3>
            ${
              activeMeds.length
                ? `<div class="ice-med-list">
                    ${activeMeds
                      .map(
                        (m) => `<div class="ice-med-row">
                          <div><strong>${esc(m.name)}</strong> <span class="badge badge-info">${esc(m.slot || "Daily")}</span></div>
                          <div class="muted" style="font-size:0.82rem;">${esc(m.instruction || "")} ${m.reconcile ? `• ${esc(m.reconcile)}` : ""}</div>
                        </div>`
                      )
                      .join("")}
                  </div>`
                : `<p class="muted" style="margin:0.3rem 0 0;">No active discharge medications recorded yet. Open Post-Discharge Recovery to add medications.</p>`
            }
          </div>

          <div class="card ice-subcard">
            <h3 class="card-title">3. Latest Baseline Vitals &amp; Trusted ICE Contacts</h3>
            ${
              vitalsLatest
                ? `<div class="ice-vitals-grid">
                    <div><span>BP</span><strong>${esc(vitalsLatest.systolic)}/${esc(vitalsLatest.diastolic)}</strong><small>mmHg</small></div>
                    <div><span>SpO2</span><strong>${esc(vitalsLatest.spo2)}%</strong><small>O₂ Sat</small></div>
                    <div><span>Sugar</span><strong>${esc(vitalsLatest.sugar)}</strong><small>mg/dL</small></div>
                    <div><span>Weight</span><strong>${esc(vitalsLatest.weight_kg)}</strong><small>kg</small></div>
                  </div>
                  <div class="muted" style="font-size:0.78rem;margin:0.3rem 0 0.65rem;">Recorded ${esc(vitalsLatest.recorded_at)} — ${esc(vitalsLatest.symptom_note || "Routine check")}</div>`
                : `<p class="muted" style="font-size:0.84rem;margin:0 0 0.65rem;">No recent recovery vitals logged in this profile yet.</p>`
            }
            <div style="display:grid;gap:0.45rem;">
              ${
                contacts.length
                  ? contacts
                      .map(
                        (c) => `<div class="ice-contact-row">
                          <div><strong>${esc(c.name)}</strong> <span class="muted">(${esc(c.relation)})</span></div>
                          <a class="btn btn-danger ice-call-btn no-print" href="tel:${esc(c.phone)}">Call ${esc(c.phone)}</a>
                          <span class="print-only">Tel: ${esc(c.phone)}</span>
                        </div>`
                      )
                      .join("")
                  : `<div class="muted">No trusted ICE contact saved yet.</div>`
              }
            </div>
          </div>
        </div>

        <div style="display:grid;gap:0.75rem;">
          <div class="card" style="text-align:center;">
            <h3 class="card-title">Offline Scannable Emergency QR &amp; Controls</h3>
            <div class="muted" style="font-size:0.84rem;">Hospital ER &amp; paramedics can scan this offline QR code even with zero mobile signal.</div>
            <div class="qr-frame" style="margin:0.75rem auto;max-width:230px;">
              ${iceQr || "<span class='muted'>QR cached after initial load</span>"}
            </div>
            <div class="form-inline" style="justify-content:center;gap:0.5rem;margin-top:0.65rem;flex-wrap:wrap;">
              <button id="btn-print-ice" class="btn btn-primary no-print" type="button">Print Full EMS Card</button>
              <button id="btn-print-wallet" class="btn btn-teal no-print" type="button">Print Pocket Wallet ICE Card</button>
              <button id="btn-copy-ice-text" class="btn btn-outline no-print" type="button">Copy Text Summary</button>
              <button id="btn-reset-all" class="btn btn-outline no-print" type="button">Reset Demo Data</button>
            </div>
            ${
              primaryContact
                ? `<div class="no-print" style="margin-top:0.7rem;">
                    <a class="btn btn-danger" style="width:100%;" href="tel:${esc(primaryContact.phone)}">1-Tap Call Primary ICE: ${esc(primaryContact.name)} (${esc(primaryContact.phone)})</a>
                  </div>`
                : ""
            }
          </div>

          <div id="ice-wallet-card" class="ice-wallet-card">
            <div class="ice-wallet-top">
              <strong>WALLET POCKET I.C.E. PASS (CUT &amp; FOLD)</strong>
              <span>BLOOD: ${esc(profile.blood_group || "?")}</span>
            </div>
            <div class="ice-wallet-body">
              <div class="ice-wallet-details">
                <div><strong>${esc(profile.full_name)}</strong> (${esc(profile.age)}y/${esc(profile.gender)})</div>
                <div>ABHA: <code>${esc(profile.abha_id || "-")}</code></div>
                <div class="ice-wallet-allergy">ALLERGY: ${allergies.length ? allergies.map(esc).join(", ") : "None"}</div>
                <div>COND: ${conditions.length ? conditions.slice(0, 3).map(esc).join(", ") : "None"}</div>
                <div>ICE: ${primaryContact ? `${esc(primaryContact.name)} ${esc(primaryContact.phone)}` : "Add Contact"}</div>
              </div>
              <div class="ice-wallet-qr">${iceQr || ""}</div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="card no-print">
      <div class="card-header">
        <div>
          <h2 class="card-title">HL7 FHIR R4 Clinical Interoperability Bundle</h2>
          <div class="muted">Live standard-compliant JSON (<code>Patient</code>, <code>ServiceRequest</code>, <code>Observation</code>, <code>MedicationAdministration</code>) ready for hospital EHR / ABDM integration.</div>
        </div>
        <div class="form-inline">
          <select id="fhir-ref-select" class="select" style="width:auto;">
            ${
              referrals.length
                ? referrals.map((r) => `<option value="${esc(r.referral_code)}">${esc(r.referral_code)} (${esc(r.patient_name)})</option>`).join("")
                : `<option value="">No referrals recorded yet</option>`
            }
          </select>
          <button id="btn-download-fhir" class="btn btn-teal" type="button">Download FHIR JSON</button>
        </div>
      </div>
      <pre id="fhir-json-pre" class="code-block">${esc(activeFhirJson)}</pre>
    </section>
  `;

  document.getElementById("btn-print-ice").addEventListener("click", () => {
    document.body.classList.remove("print-wallet-only");
    window.print();
  });

  document.getElementById("btn-print-wallet")?.addEventListener("click", () => {
    document.body.classList.add("print-wallet-only");
    const cleanup = () => {
      document.body.classList.remove("print-wallet-only");
      window.removeEventListener("afterprint", cleanup);
    };
    window.addEventListener("afterprint", cleanup);
    window.print();
    setTimeout(cleanup, 1500);
  });

  document.getElementById("btn-copy-ice-text")?.addEventListener("click", async () => {
    const txt = buildIceSummaryText(profile, latestPlan, vitalsLatest, activeMeds, stoppedMeds);
    try {
      await navigator.clipboard.writeText(txt);
      ctx.toast("Offline Emergency ICE summary copied! Ready to paste in WhatsApp/SMS.");
    } catch {
      ctx.toast("Copy unavailable on this browser; use Print EMS Card.");
    }
  });

  document.getElementById("btn-reset-all").addEventListener("click", async () => {
    await apiRequest("/api/demo/reset", { method: "POST", body: "{}" });
    ctx.toast("Demo data reset.");
    await ctx.refresh();
  });

  const sel = document.getElementById("fhir-ref-select");
  const pre = document.getElementById("fhir-json-pre");
  let currentFhirObj = fhir_sample || {};

  if (sel) {
    sel.addEventListener("change", async () => {
      if (!sel.value) return;
      currentFhirObj = await apiRequest(`/api/referrals/fhir?code=${encodeURIComponent(sel.value)}`);
      pre.textContent = JSON.stringify(currentFhirObj, null, 2);
    });
  }

  document.getElementById("btn-download-fhir").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(currentFhirObj, null, 2)], { type: "application/fhir+json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${sel?.value || "referral"}-fhir-r4.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
}
