import { apiRequest, esc } from "./api.js";
import { complianceRingSvg, vitalsTrendSvg } from "./graphics.js";

let activeSimulatorTier = 3;
let pendingDraft = null;

export function renderRecoveryView(container, bundle, ctx) {
  const { recovery_plans, recovery_logs, recovery_vitals, caregivers, adherence } = bundle;
  const activePlan = recovery_plans[0] || null;
  const activeActor = caregivers.find((c) => c.tier_level === activeSimulatorTier) || caregivers[0];
  const latestVital = recovery_vitals?.[recovery_vitals.length - 1] || null;

  container.innerHTML = `
    <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:1rem;">
      <div>
        <span class="badge badge-${adherence.zone.toLowerCase()}">ADHERENCE ZONE: ${esc(adherence.zone)}</span>
        <h2 class="card-title" style="margin-top:0.35rem;">Hospital-to-Home Recovery, Med Reconciliation &amp; Vitals Trends</h2>
        <div class="muted">
          Shows Added/Changed/Discontinued discharge drugs + longitudinal BP/SpO2 escalation + Tier 1/2/3 RBAC permissions.
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:0.8rem;flex-wrap:wrap;">
        ${complianceRingSvg(adherence.adherence_pct, adherence.zone)}
        <div>
          <div><strong>${esc(adherence.taken)}</strong> taken • <strong>${esc(adherence.missed)}</strong> missed</div>
          <div class="muted">Active Role Simulator:</div>
          <select id="sim-tier-select" class="select" style="width:auto;margin-top:0.25rem;">
            <option value="3" ${activeSimulatorTier === 3 ? "selected" : ""}>Tier 3: Full Care Manager</option>
            <option value="2" ${activeSimulatorTier === 2 ? "selected" : ""}>Tier 2: Dose Logger (Neighbor/Helper)</option>
            <option value="1" ${activeSimulatorTier === 1 ? "selected" : ""}>Tier 1: View-Only (Distant Relative)</option>
          </select>
        </div>
        <button id="btn-print-followup" class="btn btn-outline no-print" type="button">Print Follow-Up Brief</button>
      </div>
    </div>

    <div class="grid-2">
      <section class="card">
        ${
          activePlan
            ? `
            <div class="card-header">
              <div>
                <h3 class="card-title">${esc(activePlan.diagnosis)}</h3>
                <div class="muted">Discharged from ${esc(activePlan.discharge_hospital)} • Follow-Up: <strong>${esc(activePlan.follow_up_date)}</strong></div>
              </div>
              <span class="badge badge-ok">Reconciled</span>
            </div>

            <div class="alert-banner danger">
              <strong>Return to ER Immediately If:</strong>
              <ul style="margin:0.35rem 0 0;padding-left:1.2rem;">
                ${activePlan.red_flags.map((rf) => `<li>${esc(rf)}</li>`).join("")}
              </ul>
            </div>

            <h4>Reconciled Discharge Medications (Added / Changed / Stopped)</h4>
            ${activePlan.medications
              .map((m) => {
                const rec = m.reconcile || "CONTINUED";
                const recBadge =
                  rec === "DISCONTINUED"
                    ? "scam"
                    : rec.includes("CHANGED") || rec.includes("ADDED")
                    ? "verify"
                    : "safe";
                return `
              <div class="item-row">
                <div>
                  <span class="badge badge-${recBadge}">${esc(rec)}</span>
                  <strong style="margin-left:0.35rem;">${esc(m.name)}</strong> (${esc(m.slot)})
                  <div class="muted">${esc(m.instruction)}</div>
                </div>
                ${
                  rec === "DISCONTINUED"
                    ? `<span class="badge badge-scam">DO NOT TAKE</span>`
                    : `<div class="form-inline no-print">
                        <button class="btn btn-primary" data-log-med="${esc(m.name)}" data-log-status="taken" type="button">Taken</button>
                        <button class="btn btn-outline" data-log-med="${esc(m.name)}" data-log-status="missed" type="button">Missed</button>
                      </div>`
                }
              </div>
            `;
              })
              .join("")}
          `
            : `<p class="muted">No active recovery plan yet.</p>`
        }

        <h4 style="margin-top:1rem;">Recent Recovery Dose Logs</h4>
        ${recovery_logs
          .slice(0, 5)
          .map(
            (l) => `
          <div class="item-row">
            <div>
              <strong>${esc(l.med_name)}</strong> — Logged by ${esc(l.logged_by)} (Tier ${esc(l.tier_level)})
              ${l.reason ? `<div class="muted">Reason: ${esc(l.reason)}</div>` : ""}
              <div class="muted">${esc(l.logged_at.replace("T", " ").slice(0, 16))} UTC</div>
            </div>
            <span class="badge badge-${l.status === "taken" ? "ok" : "critical"}">${esc(l.status)}</span>
          </div>
        `
          )
          .join("")}
      </section>

      <div>
        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Post-Discharge Vitals &amp; Escalation Trends</h3>
              <div class="muted">Green band = target systolic recovery zone (100–140 mmHg)</div>
            </div>
            ${latestVital ? `<span class="badge badge-${latestVital.escalation_zone.toLowerCase()}">Latest: ${esc(latestVital.escalation_zone)}</span>` : ""}
          </div>
          ${vitalsTrendSvg(recovery_vitals)}

          <div class="grid-2 no-print" style="gap:0.5rem;margin-top:0.65rem;">
            <input id="rv-sys" class="input" type="number" placeholder="Systolic BP (e.g. 136)" />
            <input id="rv-dia" class="input" type="number" placeholder="Diastolic BP (e.g. 84)" />
            <input id="rv-spo2" class="input" type="number" placeholder="SpO2 % (e.g. 96)" />
            <input id="rv-sugar" class="input" type="number" placeholder="Sugar mg/dL (e.g. 128)" />
          </div>
          <div class="form-inline no-print" style="margin-top:0.55rem;">
            <input id="rv-note" class="input" style="flex:1;" placeholder="Symptom note (e.g. feeling energetic)" />
            <button id="btn-log-vital" class="btn btn-teal" type="button" ${activeSimulatorTier < 2 ? "disabled" : ""}>Log Vitals</button>
          </div>
        </section>

        <section class="card no-print">
          <h3 class="card-title">Discharge Slip Scanner (Editable Confirmation Safeguard)</h3>
          <p class="muted">Detects newly added, changed, and stopped meds into an editable card before publishing. Requires <strong>Tier 3</strong>.</p>
          <div class="form-row">
            <textarea id="discharge-raw" class="textarea" placeholder="Paste hospital discharge summary..."></textarea>
            <div class="form-inline">
              <button id="btn-parse-discharge" class="btn btn-primary" type="button">Parse Into Editable Card</button>
              <button id="btn-sample-discharge" class="chip-btn" type="button">Load Sample Discharge Note</button>
            </div>
          </div>
          <div id="discharge-confirm-box"></div>

          <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" />
          <h3 class="card-title" style="font-size:1rem;">Patient-Controlled Caregiver Permission Tiers</h3>
          ${caregivers
            .map(
              (cg) => `
            <div class="item-row">
              <div>
                <strong>${esc(cg.name)}</strong> (${esc(cg.relation)})
                <div class="muted">${esc(cg.phone)}</div>
              </div>
              <select class="select" style="width:auto;" data-cg-tier="${cg.id}" ${activeSimulatorTier < 3 ? "disabled" : ""}>
                <option value="1" ${cg.tier_level === 1 ? "selected" : ""}>Tier 1: View-Only</option>
                <option value="2" ${cg.tier_level === 2 ? "selected" : ""}>Tier 2: Dose Logger</option>
                <option value="3" ${cg.tier_level === 3 ? "selected" : ""}>Tier 3: Care Manager</option>
              </select>
            </div>
          `
            )
            .join("")}
        </section>
      </div>
    </div>
  `;

  document.getElementById("btn-print-followup").addEventListener("click", () => window.print());

  document.getElementById("sim-tier-select").addEventListener("change", (e) => {
    activeSimulatorTier = Number(e.target.value);
    renderRecoveryView(container, bundle, ctx);
    ctx.toast(`Switched simulator to Tier ${activeSimulatorTier}`);
  });

  container.querySelectorAll("[data-log-med]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!activePlan) return;
      const status = btn.getAttribute("data-log-status");
      let reason = "";
      if (status === "missed") {
        reason = window.prompt("Optional missed-dose reason (e.g. side effect, ran out, asleep):", "Forgot / asleep") || "";
      }
      try {
        await apiRequest("/api/recovery/log", {
          method: "POST",
          body: JSON.stringify({
            plan_id: activePlan.id,
            med_name: btn.getAttribute("data-log-med"),
            status,
            reason,
            logged_by: activeActor?.name || "Caregiver",
            tier_level: activeSimulatorTier,
          }),
        });
        ctx.toast(`Logged ${btn.getAttribute("data-log-med")} (${status})`);
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });

  document.getElementById("btn-log-vital").addEventListener("click", async () => {
    const systolic = parseInt(document.getElementById("rv-sys").value, 10);
    const diastolic = parseInt(document.getElementById("rv-dia").value, 10);
    const spo2 = parseInt(document.getElementById("rv-spo2").value, 10);
    const sugar = parseInt(document.getElementById("rv-sugar").value, 10);
    if (isNaN(systolic) || isNaN(diastolic) || isNaN(spo2) || isNaN(sugar)) {
      ctx.toast("Enter numeric BP, SpO2, and Sugar values.");
      return;
    }
    const res = await apiRequest("/api/recovery/vitals", {
      method: "POST",
      body: JSON.stringify({
        systolic,
        diastolic,
        spo2,
        sugar,
        symptom_note: document.getElementById("rv-note").value.trim(),
      }),
    });
    ctx.toast(`Vitals saved — Escalation Zone: ${res.escalation_zone}`);
    await ctx.refresh();
  });

  const rawEl = document.getElementById("discharge-raw");
  document.getElementById("btn-sample-discharge").addEventListener("click", () => {
    rawEl.value = [
      "Hospital: District Civil Hospital Cardiology Wing",
      "Diagnosis: Post-Angina Stabilization & Hypertension",
      "Follow-up: Next Tuesday 10:00 AM",
      "NEW: Tab Clopidogrel 75mg OD morning after breakfast",
      "INCREASE: Tab Atorvastatin 20mg HS night after dinner",
      "STOP: Tab Ibuprofen 400mg (avoid bleeding risk)",
      "Red Flag: Return to ER immediately for chest pain > 10 mins or sudden bleeding",
    ].join("\n");
    document.getElementById("btn-parse-discharge").click();
  });

  document.getElementById("btn-parse-discharge").addEventListener("click", async () => {
    const text = rawEl.value.trim();
    if (!text) return;
    pendingDraft = await apiRequest("/api/recovery/parse-discharge", {
      method: "POST",
      body: JSON.stringify({ text }),
    });
    const box = document.getElementById("discharge-confirm-box");
    box.innerHTML = `
      <div class="alert-banner warn">
        <strong>Review &amp; Confirm Extracted Recovery Card:</strong>
        <div class="form-row" style="margin-top:0.5rem;">
          <input id="draft-diag" class="input" value="${esc(pendingDraft.diagnosis)}" />
          <input id="draft-hosp" class="input" value="${esc(pendingDraft.discharge_hospital)}" />
          <div class="muted">${pendingDraft.medications.length} medication(s) reconciled &amp; ${pendingDraft.red_flags.length} red flag(s) detected.</div>
          <button id="btn-confirm-plan" class="btn btn-teal" type="button" ${activeSimulatorTier < 3 ? "disabled" : ""}>
            ${activeSimulatorTier < 3 ? "Tier 3 Required to Publish" : "Confirm & Publish Recovery Plan"}
          </button>
        </div>
      </div>
    `;
    const confirmBtn = document.getElementById("btn-confirm-plan");
    if (confirmBtn) {
      confirmBtn.addEventListener("click", async () => {
        await apiRequest("/api/recovery/plans", {
          method: "POST",
          body: JSON.stringify({
            ...pendingDraft,
            diagnosis: document.getElementById("draft-diag").value.trim(),
            discharge_hospital: document.getElementById("draft-hosp").value.trim(),
          }),
        });
        pendingDraft = null;
        ctx.toast("Confirmed recovery plan published!");
        await ctx.refresh();
      });
    }
  });

  container.querySelectorAll("[data-cg-tier]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      await apiRequest("/api/caregivers/tier", {
        method: "PATCH",
        body: JSON.stringify({
          id: Number(sel.getAttribute("data-cg-tier")),
          tier_level: Number(sel.value),
        }),
      });
      ctx.toast("Caregiver permission tier updated.");
      await ctx.refresh();
    });
  });
}
