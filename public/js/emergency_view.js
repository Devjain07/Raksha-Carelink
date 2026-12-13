import { apiRequest, esc, loadIceQrSvg } from "./api.js";

export async function renderEmergencyView(container, bundle, ctx) {
  const { profile, referrals, fhir_sample } = bundle;
  const iceQr = await loadIceQrSvg();
  const activeFhirJson = JSON.stringify(fhir_sample || {}, null, 2);

  container.innerHTML = `
    <section class="card" style="border:3px solid var(--danger);">
      <div class="sos-banner" style="margin-bottom:1rem;">
        <div>
          <div style="font-size:0.78rem;font-weight:800;letter-spacing:0.06em;">OFFLINE EMERGENCY MEDICAL ID (ABDM COMPATIBLE)</div>
          <h1 style="margin:0.2rem 0 0;font-size:1.55rem;">${esc(profile.full_name)} • Age ${esc(profile.age)} (${esc(profile.gender)})</h1>
          <div>ABHA ID: <code>${esc(profile.abha_id)}</code> • ${esc(profile.village_or_city)}</div>
        </div>
        <div style="background:#fff;color:var(--danger);padding:0.35rem 0.9rem;border-radius:999px;font-weight:900;font-size:1.25rem;">
          Blood: ${esc(profile.blood_group)}
        </div>
      </div>

      <div class="grid-2">
        <div>
          <div class="alert-banner danger">
            <strong>SEVERE ALLERGIES (PARAMEDIC ALERT):</strong><br/>
            ${profile.allergies.map(esc).join(" • ")}
          </div>
          <div class="card" style="background:var(--surface-alt);">
            <h3 class="card-title">Chronic Conditions &amp; Emergency Note</h3>
            <p><strong>Conditions:</strong> ${profile.chronic_conditions.map(esc).join(", ")}</p>
            <p style="margin-bottom:0;"><strong>Note:</strong> ${esc(profile.emergency_note)}</p>
          </div>
          <div class="card" style="background:var(--surface-alt);">
            <h3 class="card-title">Trusted Contacts</h3>
            ${profile.trusted_contacts
              .map((c) => `<div><strong>${esc(c.name)}</strong> (${esc(c.relation)}): <a href="tel:${esc(c.phone)}">${esc(c.phone)}</a></div>`)
              .join("")}
          </div>
        </div>

        <div style="text-align:center;">
          <div class="card">
            <h3 class="card-title">Offline Emergency Scan &amp; Share QR</h3>
            <div class="qr-frame" style="margin:0.75rem auto;max-width:240px;">
              ${iceQr || "<span class='muted'>QR cached after initial load</span>"}
            </div>
            <div class="form-inline" style="justify-content:center;margin-top:0.75rem;">
              <button id="btn-print-ice" class="btn btn-primary no-print" type="button">Print Emergency Card</button>
              <button id="btn-reset-all" class="btn btn-outline no-print" type="button">Reset Demo Data</button>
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
            ${referrals.map((r) => `<option value="${esc(r.referral_code)}">${esc(r.referral_code)} (${esc(r.patient_name)})</option>`).join("")}
          </select>
          <button id="btn-download-fhir" class="btn btn-teal" type="button">Download FHIR JSON</button>
        </div>
      </div>
      <pre id="fhir-json-pre" class="code-block">${esc(activeFhirJson)}</pre>
    </section>
  `;

  document.getElementById("btn-print-ice").addEventListener("click", () => window.print());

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
