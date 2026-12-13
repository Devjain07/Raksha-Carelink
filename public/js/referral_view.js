import { apiRequest, esc, loadReferralQrSvg } from "./api.js";
import { routeCorridorSvg } from "./graphics.js";

let activeSubTab = "triage"; // "triage" | "create" | "beds"
let selectedCode = null;

export async function renderReferralView(container, bundle, ctx) {
  const { referrals, referral_metrics, hospital_beds } = bundle;
  if (!selectedCode && referrals.length) {
    selectedCode = referrals[0].referral_code;
  }
  const activeRef = referrals.find((r) => r.referral_code === selectedCode) || referrals[0] || null;

  container.innerHTML = `
    ${
      referral_metrics.overdue_codes.length
        ? `<div class="alert-banner danger no-print">
            <strong>REFERRAL DROP-OFF RADAR ALERT:</strong>
            Referral(s) <strong>${referral_metrics.overdue_codes.map(esc).join(", ")}</strong> have remained <em>In Transit</em> for &gt; 60 minutes without ER arrival scan. Contact 108 ambulance / ASHA coordinator!
          </div>`
        : ""
    }

    <div class="form-inline no-print" style="margin-bottom:1rem;">
      <button class="btn ${activeSubTab === "triage" ? "btn-primary" : "btn-outline"}" data-rtab="triage" type="button">
        City ER Triage &amp; Closed-Loop Tracker
      </button>
      <button class="btn ${activeSubTab === "beds" ? "btn-teal" : "btn-outline"}" data-rtab="beds" type="button">
        Bed Matrix, Blood Bank &amp; 108 Routing
      </button>
      <button class="btn ${activeSubTab === "create" ? "btn-dark" : "btn-outline"}" data-rtab="create" type="button">
        Rural PHC: Create SBAR / Maternal Referral
      </button>
    </div>

    <div id="referral-sub-body"></div>
  `;

  container.querySelectorAll("[data-rtab]").forEach((b) => {
    b.addEventListener("click", () => {
      activeSubTab = b.getAttribute("data-rtab");
      renderReferralView(container, bundle, ctx);
    });
  });

  const body = document.getElementById("referral-sub-body");
  if (activeSubTab === "create") {
    renderCreateReferral(body, bundle, ctx);
  } else if (activeSubTab === "beds") {
    renderBedsMatrix(body, hospital_beds, activeRef, ctx);
  } else {
    await renderTriageBoard(body, referrals, hospital_beds, activeRef, ctx);
  }
}

function renderBedsMatrix(body, hospitalBeds, activeRef, ctx) {
  body.innerHTML = `
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Smart Destination Routing, Blood Bank &amp; 108 Bed Matrix</h2>
          <div class="muted">Checks real-time ICU/HDU/Trauma/Maternity beds, EmOC/OT readiness, and blood bank inventory before dispatching 108 ambulances.</div>
        </div>
        ${activeRef ? `<span class="badge badge-info">Active Referral: ${esc(activeRef.referral_code)}</span>` : ""}
      </div>

      <div class="form-inline" style="margin-bottom:0.85rem;background:var(--surface-alt);padding:0.75rem;border-radius:14px;">
        <select id="rec-spec" class="select" style="width:auto;">
          <option value="Cardiology">Cardiology / ICU</option>
          <option value="Orthopedics">Trauma / Orthopedics</option>
          <option value="Obstetrics">Maternal / EmOC</option>
        </select>
        <select id="rec-bg" class="select" style="width:auto;">
          <option value="B+">Blood: B+</option>
          <option value="O-">Blood: O-</option>
          <option value="O+">Blood: O+</option>
          <option value="A+">Blood: A+</option>
        </select>
        <label class="form-inline" style="font-weight:700;">
          <input id="rec-mat" type="checkbox" /> Maternal / Obstetric Emergency
        </label>
        <button id="btn-find-best-hosp" class="btn btn-primary" type="button">Find Best Ready Hospital</button>
      </div>
      <div id="rec-output" style="margin-bottom:0.75rem;"></div>

      ${(hospitalBeds || [])
        .map((h) => {
          const blood = h.blood_stock || {};
          return `
        <div class="item-row" style="align-items:flex-start;">
          <div style="flex:1;min-width:260px;">
            <strong>${esc(h.hospital_name)}</strong>
            <span class="badge badge-info" style="margin-left:0.35rem;">${esc(h.hfr_id)}</span>
            <span class="badge badge-${h.emoc_ready ? "ok" : "scam"}" style="margin-left:0.25rem;">${h.emoc_ready ? "EmOC + OT Ready" : "No EmOC / OT"}</span>
            <div class="muted">
              ${esc(h.distance_km)} km • 108 Unit: <strong>${esc(h.ambulance_unit)}</strong> (ETA ${esc(h.eta_minutes)}m) •
              Specialist Hotline: <a href="tel:${esc(h.specialist_phone)}">${esc(h.specialist_phone)}</a>
            </div>
            <div class="bed-pills">
              <span class="bed-pill ${h.icu_avail > 0 ? "ok" : "zero"}">ICU: ${esc(h.icu_avail)}</span>
              <span class="bed-pill ${h.oxygen_avail > 0 ? "ok" : "zero"}">O2/HDU: ${esc(h.oxygen_avail)}</span>
              <span class="bed-pill ${h.trauma_avail > 0 ? "ok" : "zero"}">Trauma: ${esc(h.trauma_avail)}</span>
              <span class="bed-pill ${h.maternity_avail > 0 ? "ok" : "zero"}">Maternity: ${esc(h.maternity_avail)}</span>
              <span class="bed-pill">Blood Bank: O-(${esc(blood["O-"] || 0)}) B+(${esc(blood["B+"] || 0)}) O+(${esc(blood["O+"] || 0)})</span>
            </div>
          </div>

          <div class="form-inline">
            <select class="select" style="width:auto;" data-bed-type="${esc(h.hospital_name)}">
              <option>ICU / CCU Bed</option>
              <option>Oxygen / HDU Bed</option>
              <option>Trauma / Ortho Bed</option>
              <option>Maternity / NICU Bed</option>
              <option>General Bed</option>
            </select>
            <button class="btn btn-teal" data-lock-bed="${esc(h.hospital_name)}" type="button" ${!activeRef ? "disabled" : ""}>
              Lock Bed (30m) &amp; Dispatch 108
            </button>
          </div>
        </div>
      `;
        })
        .join("")}
    </section>
  `;

  document.getElementById("btn-find-best-hosp").addEventListener("click", async () => {
    const res = await apiRequest("/api/referrals/recommend-hospital", {
      method: "POST",
      body: JSON.stringify({
        specialty: document.getElementById("rec-spec").value,
        blood_group: document.getElementById("rec-bg").value,
        is_maternal: document.getElementById("rec-mat").checked,
      }),
    });
    const best = res.recommendations[0];
    document.getElementById("rec-output").innerHTML = `
      <div class="alert-banner ${best.ready ? "ok" : "danger"}">
        <strong>Top Recommended Destination: ${esc(best.hospital_name)}</strong> (ETA ${esc(best.eta_minutes)} min • Unit ${esc(best.ambulance_unit)})<br/>
        Readiness: ${best.reasons.map(esc).join(" • ")}
      </div>
    `;
  });

  body.querySelectorAll("[data-lock-bed]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!activeRef) return;
      const hosp = btn.getAttribute("data-lock-bed");
      const sel = body.querySelector(`[data-bed-type="${CSS.escape(hosp)}"]`);
      try {
        const res = await apiRequest("/api/beds/reserve", {
          method: "POST",
          body: JSON.stringify({
            referral_code: activeRef.referral_code,
            hospital_name: hosp,
            bed_type: sel.value,
          }),
        });
        ctx.toast(`Locked ${res.bed_type} at ${res.hospital_name} & dispatched ${res.ambulance_unit}!`);
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });
}

async function renderTriageBoard(body, referrals, hospitalBeds, activeRef, ctx) {
  const qrSvg = activeRef ? await loadReferralQrSvg(activeRef) : "";
  const destHosp = (hospitalBeds || []).find((h) => h.hospital_name === activeRef?.to_hospital);

  body.innerHTML = `
    <div class="grid-2">
      <section class="card no-print">
        <h2 class="card-title">Scan Referral ID or Offline SMS Token at ER Desk</h2>
        <p class="muted">Paste any Referral ID (e.g. <code>RCL-2041</code>) OR an offline 2G SMS handoff token to unpack SBAR, MEWS acuity &amp; prior PHC medications.</p>
        <div class="form-inline" style="margin-bottom:0.75rem;">
          <input id="er-lookup-input" class="input" style="flex:1;" placeholder="RCL-2041 or paste offline SMS token..." value="${esc(activeRef?.referral_code || "")}" />
          <button id="btn-er-lookup" class="btn btn-primary" type="button">Unpack Handoff</button>
        </div>
        <button id="btn-test-offline-sms" class="chip-btn" type="button">Simulate Offline SMS Token Scan (No DB)</button>
        <div id="er-offline-decoded" style="margin-top:0.75rem;"></div>

        <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" />
        <h3 class="card-title" style="font-size:1rem;">Active Rural → Hospital Referrals (${referrals.length})</h3>
        ${referrals
          .map(
            (r) => `
          <div class="item-row" style="${activeRef?.referral_code === r.referral_code ? "border-color:var(--primary);border-width:2px;" : ""}">
            <div>
              <strong>${esc(r.referral_code)} — ${esc(r.patient_name)} (${esc(r.patient_age)}y)</strong>
              ${r.is_maternal ? `<span class="badge badge-critical" style="margin-left:0.3rem;">Maternal</span>` : ""}
              <div class="muted">${esc(r.from_clinic)} → ${esc(r.to_hospital)}</div>
              <div class="muted">Status: <strong>${esc(r.status)}</strong> • MEWS Acuity: <strong>${esc(r.mews_score)}</strong></div>
            </div>
            <div class="form-inline">
              <span class="badge badge-${r.urgency === "CRITICAL" ? "critical" : r.urgency === "PRIORITY" ? "verify" : "safe"}">${esc(r.urgency)}</span>
              <button class="btn btn-outline" data-pick-ref="${esc(r.referral_code)}" type="button">Open</button>
            </div>
          </div>
        `
          )
          .join("")}
      </section>

      <section class="card">
        ${
          activeRef
            ? `
            <div class="card-header">
              <div>
                <h2 class="card-title">${esc(activeRef.referral_code)} — Closed-Loop SBAR Handoff</h2>
                <div class="muted">
                  ABHA: ${esc(activeRef.abha_id || "N/A")} • Blood: <strong>${esc(activeRef.blood_group)}</strong> •
                  HFR: <code>${esc(activeRef.hfr_from || "PHC")}</code> •
                  ${activeRef.pmjay_verified ? `<span class="badge badge-ok">PM-JAY Eligible</span>` : ""}
                </div>
              </div>
              <div class="form-inline">
                <span class="badge badge-${activeRef.urgency === "CRITICAL" ? "critical" : "verify"}">${esc(activeRef.urgency)} • MEWS ${esc(activeRef.mews_score)}</span>
                <button id="btn-print-sbar" class="chip-btn no-print" type="button">Print SBAR Slip</button>
              </div>
            </div>

            ${routeCorridorSvg(activeRef.from_clinic, activeRef.to_hospital, activeRef.status, activeRef.urgency)}

            ${
              activeRef.maternal_alerts?.length
                ? `<div class="alert-banner danger" style="margin-top:0.75rem;">
                    <strong>OBSTETRIC-TRAUMA DECISION SUPPORT:</strong>
                    <ul style="margin:0.35rem 0 0;padding-left:1.2rem;">
                      ${activeRef.maternal_alerts.map((m) => `<li>${esc(m)}</li>`).join("")}
                    </ul>
                  </div>`
                : ""
            }

            ${
              activeRef.ambulance_unit || activeRef.bed_reserved
                ? `<div class="alert-banner ok" style="margin-top:0.75rem;">
                    <strong>108 Ambulance &amp; Bed Ready:</strong>
                    Unit <strong>${esc(activeRef.ambulance_unit || "Assigned")}</strong> •
                    Bed: <strong>${esc(activeRef.bed_reserved || "Pending lock")}</strong>
                    ${destHosp ? ` • <a href="tel:${esc(destHosp.specialist_phone)}">Direct ER Specialist Hotline (${esc(destHosp.specialist_phone)})</a>` : ""}
                  </div>`
                : ""
            }

            <div class="alert-banner danger" style="margin-top:0.75rem;">
              <strong>ALLERGIES:</strong> ${esc(activeRef.allergies)}<br/>
              <strong>ALREADY GIVEN AT ${esc(activeRef.from_clinic.toUpperCase())} (DO NOT REPEAT):</strong>
              ${activeRef.given_treatments.map(esc).join(" • ")}
            </div>

            <div class="card" style="background:var(--surface-alt);margin-bottom:0.75rem;">
              <div><strong>S (Situation):</strong> ${esc(activeRef.sbar_situation)}</div>
              <div><strong>B (Background):</strong> ${esc(activeRef.sbar_background)}</div>
              <div><strong>A (Assessment):</strong> ${esc(activeRef.sbar_assessment)}</div>
              <div><strong>R (Recommendation):</strong> ${esc(activeRef.sbar_recommendation)}</div>
              <div class="muted" style="margin-top:0.4rem;">
                Vitals: BP <strong>${esc(activeRef.vitals.bp)}</strong> • SpO2 <strong>${esc(activeRef.vitals.spo2)}%</strong> •
                Pulse <strong>${esc(activeRef.vitals.pulse)}</strong> • Glucose <strong>${esc(activeRef.vitals.glucose)}</strong>
              </div>
              ${activeRef.nack_reason ? `<div style="margin-top:0.4rem;color:var(--danger);"><strong>NACK Redirect Justification Logged:</strong> ${esc(activeRef.nack_reason)}</div>` : ""}
            </div>

            <div class="grid-2" style="align-items:center;margin-bottom:0.75rem;">
              <div class="qr-frame">${qrSvg || "<span class='muted'>QR ready</span>"}</div>
              <div>
                <div class="muted" style="font-weight:700;">Offline 2G SMS Handoff Token:</div>
                <code style="font-size:0.8rem;word-break:break-all;display:block;margin:0.3rem 0;">${esc(activeRef.sms_token)}</code>
                <button id="btn-copy-sms-tok" class="chip-btn no-print" type="button">Copy SMS Token</button>
              </div>
            </div>

            <div class="no-print">
              <h4 style="margin:0.5rem 0;">Mandatory Closed-Loop ACK / NACK Accountability</h4>
              <div class="form-row">
                <input id="er-notes-input" class="input" placeholder="ER clinician note or mandatory clinical reason if redirecting (NACK)" value="${esc(activeRef.er_notes || activeRef.nack_reason)}" />
                <div class="form-inline">
                  ${["In Transit", "Arrived at ER", "Admitted / Treated", "Discharged Home"]
                    .map(
                      (st) => `<button class="btn ${activeRef.status === st ? "btn-primary" : "btn-outline"}" data-set-ref-status="${esc(st)}" type="button">${esc(st)}</button>`
                    )
                    .join("")}
                  <button class="btn btn-danger" data-set-ref-status="Redirected / NACK" type="button">Redirect / NACK (Needs Reason)</button>
                </div>
              </div>
            </div>
          `
            : `<p class="muted">Select a referral on the left to inspect its SBAR &amp; QR handoff.</p>`
        }
      </section>
    </div>
  `;

  body.querySelectorAll("[data-pick-ref]").forEach((b) => {
    b.addEventListener("click", () => {
      selectedCode = b.getAttribute("data-pick-ref");
      ctx.refresh();
    });
  });

  const printSbar = document.getElementById("btn-print-sbar");
  if (printSbar) {
    printSbar.addEventListener("click", () => window.print());
  }

  document.getElementById("btn-test-offline-sms").addEventListener("click", async () => {
    const sampleToken = "RCL-8812|CRIT|MEWS5|MAT|Meera27F|O-|ALLERGY:None|BP164/106|SPO2:92|GIVEN:MgSO4-4g|TO:Obstetrics";
    document.getElementById("er-lookup-input").value = sampleToken;
    document.getElementById("btn-er-lookup").click();
  });

  document.getElementById("btn-er-lookup").addEventListener("click", async () => {
    const token = document.getElementById("er-lookup-input").value.trim();
    if (!token) return;
    try {
      const res = await apiRequest(`/api/referrals/lookup?token=${encodeURIComponent(token)}`);
      if (res.source === "database") {
        selectedCode = res.referral.referral_code;
        await ctx.refresh();
        ctx.toast(`Loaded referral ${selectedCode}`);
      } else {
        const d = res.decoded;
        document.getElementById("er-offline-decoded").innerHTML = `
          <div class="alert-banner warn">
            <strong>OFFLINE SMS TOKEN DECODED (${esc(d.referral_code)}) — ${esc(d.urgency)} ${d.mews_score ? `(MEWS ${esc(d.mews_score)})` : ""} ${d.is_maternal ? "• MATERNAL" : ""}</strong>
            <div>Patient: <strong>${esc(d.patient_summary)}</strong> (${esc(d.blood_group)}) • Target: ${esc(d.target_specialty)}</div>
            <div>Allergies: <strong>${esc(d.allergies || "None")}</strong> • BP ${esc(d.bp)} • SpO2 ${esc(d.spo2)}%</div>
            <div><strong>Already Given at PHC:</strong> ${d.given_treatments.map(esc).join(", ") || "None"}</div>
          </div>
        `;
      }
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  if (activeRef) {
    const copyTok = document.getElementById("btn-copy-sms-tok");
    if (copyTok) {
      copyTok.addEventListener("click", async () => {
        await navigator.clipboard?.writeText(activeRef.sms_token).catch(() => {});
        ctx.toast("SMS Handoff Token copied!");
      });
    }
    body.querySelectorAll("[data-set-ref-status]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const status = btn.getAttribute("data-set-ref-status");
        const note = document.getElementById("er-notes-input").value.trim();
        try {
          await apiRequest("/api/referrals/status", {
            method: "PATCH",
            body: JSON.stringify({
              referral_code: activeRef.referral_code,
              status,
              er_notes: note,
              nack_reason: status === "Redirected / NACK" ? note : "",
            }),
          });
          ctx.toast(`Status updated to ${status}`);
          await ctx.refresh();
        } catch (err) {
          ctx.toast(err.message);
        }
      });
    });
  }
}

function renderCreateReferral(body, bundle, ctx) {
  const p = bundle.profile;
  const hospitals = bundle.hospital_beds || [];
  body.innerHTML = `
    <section class="card">
      <h2 class="card-title">Rural PHC: Create SBAR Referral + Maternal Decision Support + 30m Bed Lock</h2>
      <p class="muted">Captures departure vitals, calculates MEWS acuity, runs maternal-trauma hemorrhage/pre-eclampsia safeguards, locks a bed &amp; dispatches 108 ambulance.</p>

      <div style="margin-bottom:0.85rem;">
        <label class="form-inline" style="font-weight:800;color:var(--danger);cursor:pointer;">
          <input id="ref-maternal" type="checkbox" />
          Obstetric / Pregnant Patient (Activates Maternal-Trauma 35% Reserve &amp; Pre-Eclampsia Safeguards)
        </label>
      </div>

      <div class="grid-2" style="gap:0.7rem;">
        <div><label class="muted">Patient Name</label><input id="ref-pname" class="input" value="${esc(p.full_name)}" /></div>
        <div><label class="muted">Age &amp; Blood Group</label>
          <div class="form-inline">
            <input id="ref-age" class="input" type="number" value="${esc(p.age)}" style="width:90px;" />
            <input id="ref-blood" class="input" value="${esc(p.blood_group)}" style="flex:1;" />
          </div>
        </div>
        <div><label class="muted">From Rural Clinic</label><input id="ref-from" class="input" value="PHC Rampur" /></div>
        <div><label class="muted">To Receiving Hospital</label>
          <select id="ref-to" class="select">
            ${hospitals.map((h) => `<option value="${esc(h.hospital_name)}">${esc(h.hospital_name)} (${esc(h.icu_avail)} ICU / ${esc(h.maternity_avail)} Mat)</option>`).join("")}
          </select>
        </div>
        <div><label class="muted">Bed Type to Lock &amp; Hold (30m)</label>
          <select id="ref-bed-type" class="select">
            <option>ICU / CCU Bed</option>
            <option>Maternity / NICU Bed</option>
            <option>Oxygen / HDU Bed</option>
            <option>Trauma / Ortho Bed</option>
            <option>General Bed</option>
          </select>
        </div>
        <div><label class="muted">Target Specialty</label><input id="ref-spec" class="input" value="Cardiology / Emergency" /></div>
        <div><label class="muted">Allergies</label><input id="ref-allergy" class="input" value="${esc(p.allergies.join(", "))}" /></div>
        <div><label class="muted">Departure Vitals (BP / SpO2 / Pulse — Auto MEWS)</label>
          <div class="form-inline">
            <input id="ref-bp" class="input" value="174/102" style="flex:1;" placeholder="BP" />
            <input id="ref-spo2" class="input" value="91" style="width:80px;" placeholder="SpO2" />
            <input id="ref-pulse" class="input" value="112" style="width:80px;" placeholder="Pulse" />
          </div>
        </div>
      </div>

      <div class="form-row" style="margin-top:0.7rem;">
        <div><label class="muted">Medications / Fluids Already Given at Rural Clinic (comma-separated)</label>
          <input id="ref-meds" class="input" value="Aspirin 300mg PO, IV Normal Saline 250mL" />
        </div>
        <div><label class="muted">S — Situation (Chief Complaint)</label>
          <input id="ref-s" class="input" value="Sudden shortness of breath and elevated BP for 1 hour." />
        </div>
        <div><label class="muted">B — Background</label>
          <input id="ref-b" class="input" value="Hypertension & Diabetes; Aspirin 300mg given at PHC." />
        </div>
        <div><label class="muted">A — Assessment &amp; R — Recommendation</label>
          <input id="ref-ar" class="input" value="Suspected hypertensive heart strain; needs urgent ECG & Troponin at District ER." />
        </div>
      </div>

      <button id="btn-submit-referral" class="btn btn-teal btn-lg" type="button">Create SBAR Referral + Lock Bed + Dispatch 108</button>
    </section>
  `;

  document.getElementById("btn-submit-referral").addEventListener("click", async () => {
    const res = await apiRequest("/api/referrals", {
      method: "POST",
      body: JSON.stringify({
        patient_name: document.getElementById("ref-pname").value.trim(),
        patient_age: Number(document.getElementById("ref-age").value || 65),
        blood_group: document.getElementById("ref-blood").value.trim(),
        abha_id: p.abha_id,
        from_clinic: document.getElementById("ref-from").value.trim(),
        to_hospital: document.getElementById("ref-to").value,
        bed_type: document.getElementById("ref-bed-type").value,
        reserve_bed: true,
        is_maternal: document.getElementById("ref-maternal").checked,
        target_specialty: document.getElementById("ref-spec").value.trim(),
        allergies: document.getElementById("ref-allergy").value.trim(),
        bp: document.getElementById("ref-bp").value.trim(),
        spo2: document.getElementById("ref-spo2").value.trim(),
        pulse: document.getElementById("ref-pulse").value.trim(),
        given_treatments: document.getElementById("ref-meds").value.trim(),
        sbar_situation: document.getElementById("ref-s").value.trim(),
        sbar_background: document.getElementById("ref-b").value.trim(),
        sbar_assessment: document.getElementById("ref-ar").value.trim(),
        sbar_recommendation: document.getElementById("ref-ar").value.trim(),
      }),
    });
    selectedCode = res.referral_code;
    activeSubTab = "triage";
    ctx.toast(`Created ${res.referral_code} (MEWS ${res.mews_score}) & locked bed!`);
    await ctx.refresh();
  });
}
