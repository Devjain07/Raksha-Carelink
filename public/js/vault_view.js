import { apiRequest, esc } from "./api.js";
import { securityShieldSvg } from "./graphics.js";

const DOC_CATEGORIES = [
  "Medical Report",
  "Discharge Paper",
  "Prescription",
  "Receipt",
  "Personal Confidential",
];

let pendingSetupQr = null;
let selectedCategoryFilter = "ALL";
let activePreviewDoc = null;

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Could not read selected file"));
    reader.readAsDataURL(file);
  });
}

function safeDownloadDataUrl(dataUrl) {
  const s = String(dataUrl || "");
  if (
    s.startsWith("data:application/pdf;base64,") ||
    s.startsWith("data:image/png;base64,") ||
    s.startsWith("data:image/jpeg;base64,") ||
    s.startsWith("data:image/jpg;base64,") ||
    s.startsWith("data:image/webp;base64,")
  ) {
    return s;
  }
  return "";
}

export async function renderVaultView(container, _bundle, ctx) {
  let status = { authenticated: false, totp_enabled: false, vault_unlocked: false, doc_count: 0 };
  try {
    status = await apiRequest("/api/vault/status");
  } catch {
    status = { authenticated: Boolean(ctx.authUser), totp_enabled: Boolean(ctx.authUser?.totp_enabled), vault_unlocked: false, doc_count: 0 };
  }

  if (!status.authenticated) {
    container.innerHTML = `
      <section class="security-banner">
        <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap;">
          ${securityShieldSvg(false)}
          <div>
            <div style="font-size:0.78rem;font-weight:800;letter-spacing:0.06em;">CONFIDENTIAL PERSONAL &amp; MEDICAL VAULT</div>
            <h1 style="margin:0.15rem 0 0;font-size:1.5rem;">Sign In Required to Access Confidential Documents</h1>
            <div style="opacity:0.9;">Medical reports, discharge papers, receipts, prescriptions &amp; personal records are strictly isolated per user account and locked by Password + Microsoft Authenticator 2FA.</div>
          </div>
        </div>
        <button id="vault-signin-btn" class="btn btn-teal btn-lg" type="button">Sign In / Create Private Profile</button>
      </section>
      <div class="card">
        <h2 class="card-title">Why This Vault Requires Password + Microsoft Authenticator 2FA</h2>
        <p class="muted">Even if someone borrows your unlocked device or asks Raksha Mitra AI, confidential documents, discharge papers, prescriptions, receipts, and personal details can NEVER be viewed without verifying BOTH your account password and a fresh 6-digit Microsoft Authenticator code.</p>
      </div>
    `;
    document.getElementById("vault-signin-btn")?.addEventListener("click", () => ctx.openAuthModal && ctx.openAuthModal());
    return;
  }

  if (!status.totp_enabled) {
    container.innerHTML = `
      <section class="security-banner">
        <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap;">
          ${securityShieldSvg(false)}
          <div>
            <div style="font-size:0.78rem;font-weight:800;letter-spacing:0.06em;">STEP-UP SECURITY REQUIRED</div>
            <h1 style="margin:0.15rem 0 0;font-size:1.5rem;">Enable Microsoft Authenticator 2FA to Unlock Confidential Docs</h1>
            <div style="opacity:0.9;">Stored documents (${esc(status.doc_count)}) remain encrypted until Microsoft Authenticator Two-Factor Authentication is linked.</div>
          </div>
        </div>
      </section>

      <section class="card" style="max-width:740px;">
        <span class="badge badge-info">MICROSOFT AUTHENTICATOR (RFC 6238 TOTP)</span>
        <h2 class="card-title" style="margin-top:0.4rem;">Link Your Microsoft Authenticator App</h2>
        <p class="muted">1. Enter your account password to generate your personal 2FA QR code.<br/>2. Open <strong>Microsoft Authenticator</strong> → Tap <strong>+</strong> → <strong>Other account (Google, Facebook, etc.)</strong> → Scan the QR code.<br/>3. Enter the 6-digit code shown in the app below.</p>
        <div class="form-inline" style="margin-bottom:0.75rem;">
          <input id="v2fa-pass" class="input" type="password" placeholder="Enter your account password" style="flex:1;min-width:220px;" />
          <button id="v2fa-start-btn" class="btn btn-primary" type="button">Generate 2FA QR Code</button>
        </div>
        <div id="v2fa-setup-area" class="${pendingSetupQr ? "" : "hidden"}">
          <div class="grid-2" style="gap:1rem;align-items:center;margin-top:0.5rem;">
            <div id="v2fa-qr-box" class="qr-frame" style="min-height:170px;">${pendingSetupQr?.qr_svg || ""}</div>
            <div>
              <div class="muted" style="font-weight:700;margin-bottom:0.25rem;">Manual Setup Secret Key (if unable to scan):</div>
              <code id="v2fa-manual-secret" style="display:block;padding:0.5rem;background:var(--surface-alt);border-radius:8px;word-break:break-all;margin-bottom:0.75rem;">${esc(pendingSetupQr?.secret_manual || "")}</code>
              <label class="muted" style="font-weight:700;">Enter 6-Digit Microsoft Authenticator Code</label>
              <div class="form-inline" style="margin-top:0.3rem;">
                <input id="v2fa-confirm-code" class="input" inputmode="numeric" maxlength="6" placeholder="6-digit code" style="width:150px;" />
                <button id="v2fa-confirm-btn" class="btn btn-teal" type="button">Activate 2FA</button>
              </div>
            </div>
          </div>
        </div>
      </section>
    `;

    document.getElementById("v2fa-start-btn")?.addEventListener("click", async () => {
      const pw = document.getElementById("v2fa-pass")?.value || "";
      if (!pw) {
        ctx.toast("Enter your current account password first.");
        return;
      }
      try {
        const res = await apiRequest("/api/auth/2fa/setup", {
          method: "POST",
          body: JSON.stringify({ password: pw }),
        });
        pendingSetupQr = res;
        await renderVaultView(container, _bundle, ctx);
        ctx.toast("QR code ready — scan in Microsoft Authenticator!");
      } catch (err) {
        ctx.toast(err.message);
      }
    });

    document.getElementById("v2fa-confirm-btn")?.addEventListener("click", async () => {
      const code = document.getElementById("v2fa-confirm-code")?.value.trim() || "";
      if (!code) {
        ctx.toast("Enter the 6-digit code from Microsoft Authenticator.");
        return;
      }
      try {
        const res = await apiRequest("/api/auth/2fa/confirm", {
          method: "POST",
          body: JSON.stringify({ totp_code: code }),
        });
        pendingSetupQr = null;
        if (ctx.onAuthUpdated && res.user) ctx.onAuthUpdated(res.user);
        ctx.toast(res.message || "Microsoft Authenticator 2FA enabled!");
        await renderVaultView(container, _bundle, ctx);
      } catch (err) {
        ctx.toast(err.message);
      }
    });
    return;
  }

  if (!status.vault_unlocked) {
    container.innerHTML = `
      <section class="security-banner">
        <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap;">
          ${securityShieldSvg(true)}
          <div>
            <div style="font-size:0.78rem;font-weight:800;letter-spacing:0.06em;">ENCRYPTED AT REST • DOUBLE-LOCKED BY PASSWORD + 2FA</div>
            <h1 style="margin:0.15rem 0 0;font-size:1.5rem;">Confidential Medical &amp; Personal Documents Vault (LOCKED)</h1>
            <div style="opacity:0.9;">${esc(status.doc_count)} encrypted record(s) safely stored. Enter BOTH your account password and your current 6-digit Microsoft Authenticator code to unlock for 15 minutes.</div>
          </div>
        </div>
      </section>

      <section class="card" style="max-width:560px;">
        <span class="badge badge-ok">MICROSOFT AUTHENTICATOR 2FA ARMED</span>
        <h2 class="card-title" style="margin-top:0.35rem;">Verify Password + Authenticator Code</h2>
        <div class="form-row">
          <div>
            <label class="muted">Account Password</label>
            <input id="vault-unlock-pw" class="input" type="password" autocomplete="current-password" placeholder="Enter your password" />
          </div>
          <div>
            <label class="muted">Microsoft Authenticator 6-Digit Code</label>
            <input id="vault-unlock-code" class="input" inputmode="numeric" maxlength="6" placeholder="e.g. 482910" />
          </div>
          <button id="vault-unlock-btn" class="btn btn-primary btn-lg" type="button">Unlock Confidential Vault (15 min)</button>
        </div>
      </section>
    `;

    document.getElementById("vault-unlock-btn")?.addEventListener("click", async () => {
      const password = document.getElementById("vault-unlock-pw")?.value || "";
      const totp_code = document.getElementById("vault-unlock-code")?.value.trim() || "";
      if (!password || !totp_code) {
        ctx.toast("Enter both your password and 6-digit Microsoft Authenticator code.");
        return;
      }
      try {
        const res = await apiRequest("/api/vault/unlock", {
          method: "POST",
          body: JSON.stringify({ password, totp_code }),
        });
        ctx.toast(res.message || "Confidential Vault unlocked!");
        await renderVaultView(container, _bundle, ctx);
      } catch (err) {
        ctx.toast(err.message);
      }
    });
    return;
  }

  // Vault UNLOCKED — load encrypted documents
  let docs = [];
  try {
    const res = await apiRequest("/api/vault/documents");
    docs = res.documents || [];
  } catch (err) {
    ctx.toast(err.message);
  }

  const filteredDocs = selectedCategoryFilter === "ALL"
    ? docs
    : docs.filter((d) => d.category === selectedCategoryFilter);

  container.innerHTML = `
    <section class="security-banner">
      <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap;">
        ${securityShieldSvg(true)}
        <div>
          <div style="font-size:0.78rem;font-weight:800;letter-spacing:0.06em;">UNLOCKED VIA PASSWORD + MICROSOFT AUTHENTICATOR 2FA</div>
          <h1 style="margin:0.15rem 0 0;font-size:1.5rem;">Confidential Personal &amp; Medical Documents Vault</h1>
          <div style="opacity:0.9;">All reports, discharge papers, prescriptions, receipts &amp; personal records are encrypted at rest and verified with SHA-256 integrity.</div>
        </div>
      </div>
      <button id="vault-lock-now-btn" class="btn btn-danger btn-lg" type="button">Lock Vault Now</button>
    </section>

    <div class="grid-2" style="align-items:start;">
      <section class="card">
        <span class="badge badge-info">ENCRYPT &amp; STORE RECORD</span>
        <h2 class="card-title" style="margin-top:0.35rem;">Add Confidential Document / Data</h2>
        <div class="form-row">
          <div>
            <label class="muted">Document Category</label>
            <select id="vdoc-cat" class="input">
              ${DOC_CATEGORIES.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("")}
            </select>
          </div>
          <div>
            <label class="muted">Title / Description</label>
            <input id="vdoc-title" class="input" placeholder="e.g. Echo Cardiogram Report or Discharge Summary" />
          </div>
          <div class="grid-2" style="gap:0.55rem;">
            <div>
              <label class="muted">Hospital / Doctor / Issuer</label>
              <input id="vdoc-issuer" class="input" placeholder="e.g. District Civil Hospital" />
            </div>
            <div>
              <label class="muted">Document Date</label>
              <input id="vdoc-date" class="input" type="date" value="${new Date().toISOString().slice(0, 10)}" />
            </div>
          </div>
          <div>
            <label class="muted">Confidential Notes / Details</label>
            <textarea id="vdoc-notes" class="textarea" placeholder="Medication dosage, lab readings, receipt amount, insurance policy or private notes..."></textarea>
          </div>
          <div>
            <label class="muted">Attach File (Optional — PDF, PNG, JPEG, or WebP max 1.8 MB)</label>
            <input id="vdoc-file" class="input" type="file" accept=".pdf,image/png,image/jpeg,image/webp" />
          </div>
          <button id="vdoc-save-btn" class="btn btn-primary btn-lg" type="button">Encrypt &amp; Save Document</button>
        </div>
      </section>

      <section class="card">
        <div class="card-header" style="margin-bottom:0.65rem;">
          <div>
            <h2 class="card-title">Stored Confidential Records (${esc(docs.length)})</h2>
            <div class="muted">Filter by category and inspect verified attachments</div>
          </div>
        </div>
        <div class="form-inline" style="margin-bottom:0.75rem;">
          <button class="chip-btn ${selectedCategoryFilter === "ALL" ? "active" : ""}" data-vcat="ALL" type="button">All (${esc(docs.length)})</button>
          ${DOC_CATEGORIES.map((c) => `<button class="chip-btn ${selectedCategoryFilter === c ? "active" : ""}" data-vcat="${esc(c)}" type="button">${esc(c)}</button>`).join("")}
        </div>

        <div id="vdoc-list" class="form-row">
          ${
            filteredDocs.length
              ? filteredDocs
                  .map(
                    (d) => `
                  <div class="security-subcard" style="margin-top:0;">
                    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;flex-wrap:wrap;">
                      <div>
                        <span class="badge badge-info">${esc(d.category)}</span>
                        <span class="muted" style="font-size:0.76rem;margin-left:0.35rem;"><code>${esc(d.doc_ref)}</code></span>
                        <h3 style="margin:0.3rem 0 0.15rem;font-size:1.02rem;">${esc(d.title)}</h3>
                        <div class="muted">${esc(d.issuer || "Personal Record")} • ${esc(d.doc_date || d.created_at.slice(0, 10))}</div>
                      </div>
                      <div class="form-inline">
                        <button class="btn btn-outline" data-vview="${esc(d.id)}" type="button">View</button>
                        <button class="btn btn-danger" data-vdel="${esc(d.id)}" type="button">Delete</button>
                      </div>
                    </div>
                    ${d.notes ? `<p style="margin:0.5rem 0 0.2rem;font-size:0.9rem;white-space:pre-wrap;">${esc(d.notes)}</p>` : ""}
                    <div class="muted" style="font-size:0.76rem;margin-top:0.35rem;">
                      ${d.has_attachment ? `Attachment: <strong>${esc(d.file_name || "Attached File")}</strong> • ` : ""}
                      Integrity Seal: <code>${esc(d.integrity_sha256)}...</code>
                    </div>
                  </div>
                `
                  )
                  .join("")
              : `<div class="muted">No confidential documents stored in this category yet.</div>`
          }
        </div>

        ${
          activePreviewDoc
            ? `
            <div class="security-subcard" style="border:2px solid var(--primary);margin-top:1rem;">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
                <div>
                  <span class="badge badge-ok">${activePreviewDoc.integrity_verified ? "SHA-256 INTEGRITY VERIFIED" : "INTEGRITY CHECK"}</span>
                  <h3 style="margin:0.25rem 0 0;">${esc(activePreviewDoc.title)} (${esc(activePreviewDoc.category)})</h3>
                </div>
                <button id="vdoc-close-preview" class="btn btn-outline" type="button">Close Preview</button>
              </div>
              <p class="muted" style="margin:0.35rem 0;">Issuer: ${esc(activePreviewDoc.issuer || "N/A")} • Date: ${esc(activePreviewDoc.doc_date)}</p>
              ${activePreviewDoc.notes ? `<div style="white-space:pre-wrap;margin-bottom:0.65rem;">${esc(activePreviewDoc.notes)}</div>` : ""}
              ${
                safeDownloadDataUrl(activePreviewDoc.file_data_url)
                  ? `
                    <div style="margin-top:0.5rem;">
                      ${
                        activePreviewDoc.file_data_url.startsWith("data:image/")
                          ? `<img src="${esc(safeDownloadDataUrl(activePreviewDoc.file_data_url))}" alt="${esc(activePreviewDoc.title)}" style="max-width:100%;max-height:360px;border-radius:10px;border:1px solid var(--border);" />`
                          : `<div class="muted" style="margin-bottom:0.45rem;">PDF Attachment: <strong>${esc(activePreviewDoc.file_name || "document.pdf")}</strong></div>`
                      }
                      <div style="margin-top:0.5rem;">
                        <a class="btn btn-teal" href="${esc(safeDownloadDataUrl(activePreviewDoc.file_data_url))}" download="${esc(activePreviewDoc.file_name || activePreviewDoc.doc_ref)}">Download Verified File</a>
                      </div>
                    </div>
                  `
                  : ""
              }
            </div>
          `
            : ""
        }
      </section>
    </div>
  `;

  document.getElementById("vault-lock-now-btn")?.addEventListener("click", async () => {
    activePreviewDoc = null;
    await apiRequest("/api/vault/lock", { method: "POST", body: "{}" });
    ctx.toast("Confidential Documents Vault locked.");
    await renderVaultView(container, _bundle, ctx);
  });

  container.querySelectorAll("[data-vcat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedCategoryFilter = btn.getAttribute("data-vcat") || "ALL";
      renderVaultView(container, _bundle, ctx);
    });
  });

  document.getElementById("vdoc-file")?.addEventListener("change", (e) => {
    const f = e.target.files?.[0];
    if (f && f.size > 1_800_000) {
      ctx.toast("File exceeds 1.8 MB limit.");
      e.target.value = "";
    }
  });

  document.getElementById("vdoc-save-btn")?.addEventListener("click", async () => {
    const title = document.getElementById("vdoc-title")?.value.trim() || "";
    const category = document.getElementById("vdoc-cat")?.value || "Medical Report";
    const issuer = document.getElementById("vdoc-issuer")?.value.trim() || "";
    const doc_date = document.getElementById("vdoc-date")?.value || "";
    const notes = document.getElementById("vdoc-notes")?.value.trim() || "";
    const fileInput = document.getElementById("vdoc-file");
    const file = fileInput?.files?.[0];
    if (!title) {
      ctx.toast("Enter a document title first.");
      return;
    }
    let file_name = "";
    let file_mime = "";
    let file_data_url = "";
    if (file) {
      try {
        file_name = file.name;
        file_mime = file.type || "application/octet-stream";
        file_data_url = await readFileAsDataUrl(file);
      } catch (err) {
        ctx.toast(err.message);
        return;
      }
    }
    try {
      await apiRequest("/api/vault/documents", {
        method: "POST",
        body: JSON.stringify({ category, title, issuer, doc_date, notes, file_name, file_mime, file_data_url }),
      });
      ctx.toast("Confidential document encrypted & stored!");
      await renderVaultView(container, _bundle, ctx);
    } catch (err) {
      ctx.toast(err.message);
    }
  });

  container.querySelectorAll("[data-vview]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-vview");
      try {
        const res = await apiRequest(`/api/vault/documents/view?id=${encodeURIComponent(id)}`);
        activePreviewDoc = res.document;
        await renderVaultView(container, _bundle, ctx);
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });

  container.querySelectorAll("[data-vdel]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.getAttribute("data-vdel"));
      try {
        await apiRequest("/api/vault/documents/delete", {
          method: "POST",
          body: JSON.stringify({ id }),
        });
        if (activePreviewDoc?.id === id) activePreviewDoc = null;
        ctx.toast("Confidential document deleted.");
        await renderVaultView(container, _bundle, ctx);
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });

  document.getElementById("vdoc-close-preview")?.addEventListener("click", () => {
    activePreviewDoc = null;
    renderVaultView(container, _bundle, ctx);
  });
}
