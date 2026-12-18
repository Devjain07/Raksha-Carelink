import { apiRequest, esc, setCurrentSpaceId } from "./api.js";
import {
  getVoicePrefs,
  listVoicesForLang,
  onSpeechStateChange,
  saveVoicePrefs,
  setCloudTtsAvailable,
  speakText,
  startVoiceInput,
  stopSpeaking,
} from "./voice.js";

let chatHistory = [];
let pendingEnquiry = null;
let isSending = false;

function safeHttpsUrl(url) {
  const s = String(url || "").trim();
  return s.startsWith("https://") ? s : "";
}

/**
 * XSS-safe lightweight Markdown formatter: escapes ALL HTML first via esc(),
 * then converts **bold**, `inline code`, and *italic* safely.
 */
function renderSafeMarkdown(rawText) {
  let html = esc(rawText || "");
  html = html.replace(/`([^`\n]{1,140})`/g, "<code>$1</code>");
  html = html.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?]|$)/g, "$1<em>$2</em>");
  return html;
}

async function executeAssistantActions(actions, ctx) {
  for (const act of actions || []) {
    if (act.type === "navigate" && act.mode) {
      ctx.setMode(act.mode);
    } else if (act.type === "start_guide_tour" && ctx.startGuideTour) {
      ctx.startGuideTour({ sectionMode: act.section_mode || null });
    } else if (act.type === "set_lang" && ctx.setLang) {
      ctx.setLang(act.lang);
    } else if (act.type === "set_font" && ctx.setFontXl) {
      ctx.setFontXl(Boolean(act.xl));
    } else if (act.type === "set_contrast" && ctx.setContrast) {
      ctx.setContrast(Boolean(act.enable));
    } else if (act.type === "read_aloud" && ctx.readCurrentScreen) {
      ctx.readCurrentScreen();
    } else if (act.type === "stop_reading") {
      stopSpeaking();
    } else if (act.type === "open_profile") {
      ctx.openProfileModal();
    } else if (act.type === "open_workspace") {
      ctx.openWorkspaceModal();
    } else if (act.type === "open_sos_countdown") {
      ctx.openSosCountdown();
    } else if (act.type === "toggle_siren" && ctx.setSiren) {
      ctx.setSiren(Boolean(act.enable));
    } else if (act.type === "toggle_decoy") {
      setTimeout(() => {
        const btn = document.getElementById(act.enable ? "btn-decoy-cover" : "btn-exit-decoy");
        if (btn) btn.click();
      }, 60);
    } else if (act.type === "mask_sos" && ctx.maskSosId && act.sos_id) {
      ctx.maskSosId(act.sos_id);
    } else if (act.type === "send_ping" && ctx.sendHeartbeatNow) {
      await ctx.sendHeartbeatNow();
    } else if (act.type === "switch_space" && act.space_id) {
      setCurrentSpaceId(act.space_id);
      await ctx.refresh();
    }
  }
}

export function initAssistantWidget(getCtx) {
  const drawer = document.getElementById("assistant-drawer");
  const fab = document.getElementById("btn-assistant-fab");
  const headerBtn = document.getElementById("btn-assistant");
  const closeBtn = document.getElementById("btn-close-assistant");
  const homeBtn = document.getElementById("asst-home-btn");
  const settingsBtn = document.getElementById("asst-settings-toggle");
  const popover = document.getElementById("asst-voice-popover");
  const welcomeEl = document.getElementById("asst-welcome-screen");
  const heroEmblem = document.getElementById("asst-hero-emblem");
  const msgBox = document.getElementById("asst-messages");
  const inputEl = document.getElementById("asst-input");
  const sendBtn = document.getElementById("asst-send");
  const micBtn = document.getElementById("asst-mic");
  const autoSpeakEl = document.getElementById("asst-auto-speak");
  const webToggleEl = document.getElementById("asst-web-toggle");
  const voiceSelectEl = document.getElementById("asst-voice-select");
  const rateSelectEl = document.getElementById("asst-rate-select");
  const styleSelectEl = document.getElementById("asst-style-select");
  const testVoiceBtn = document.getElementById("asst-test-voice");

  if (!drawer || !msgBox) return;

  apiRequest("/api/assistant/capabilities")
    .then((caps) => {
      if (caps && typeof caps.cloud_tts === "boolean") {
        setCloudTtsAvailable(caps.cloud_tts);
      }
      const subEl = drawer.querySelector(".asst-brand-sub");
      if (subEl && caps?.knowledge_engines) {
        const hasLlm = Boolean(caps.knowledge_engines.has_frontier_llm);
        subEl.textContent = hasLlm
          ? "Web-Grounded Frontier AI • Voice & Safety"
          : "Live Global APIs + Safety AI (add key for full LLM)";
      }
    })
    .catch(() => {});

  const populateVoices = () => {
    if (!voiceSelectEl) return;
    const ctx = getCtx();
    const langCode = ctx.lang === "hi" ? "hi-IN" : "en-IN";
    const voices = listVoicesForLang(langCode);
    const prefs = getVoicePrefs();
    voiceSelectEl.innerHTML =
      `<option value="">Natural Female</option>` +
      voices
        .slice(0, 14)
        .map(
          (v) =>
            `<option value="${esc(v.name)}" ${prefs.voiceName === v.name ? "selected" : ""}>${esc(v.name)} (${esc(v.lang)})</option>`
        )
        .join("");
    if (rateSelectEl) rateSelectEl.value = String(prefs.rate || 0.96);
    if (styleSelectEl) styleSelectEl.value = prefs.style || "warm";
  };

  if ("speechSynthesis" in window && "onvoiceschanged" in window.speechSynthesis) {
    window.speechSynthesis.addEventListener("voiceschanged", populateVoices);
  }

  onSpeechStateChange((speaking) => {
    if (heroEmblem) heroEmblem.classList.toggle("speaking", speaking);
  });

  voiceSelectEl?.addEventListener("change", () => saveVoicePrefs({ voiceName: voiceSelectEl.value }));
  rateSelectEl?.addEventListener("change", () => saveVoicePrefs({ rate: Number(rateSelectEl.value) }));
  styleSelectEl?.addEventListener("change", () => saveVoicePrefs({ style: styleSelectEl.value }));

  testVoiceBtn?.addEventListener("click", () => {
    const ctx = getCtx();
    const langCode = ctx.lang === "hi" ? "hi-IN" : "en-IN";
    speakText(
      ctx.lang === "hi"
        ? "नमस्ते! मैं रक्षा मित्र हूँ। आप मुझसे दुनिया के किसी भी विषय पर सवाल पूछ सकती हैं या कोई भी संदिग्ध लिंक जांचवा सकती हैं।"
        : "Hello! I'm Raksha Mitra, your AI assistant. Ask me anything in the world, or share a suspicious link, call, or message and I'll check it carefully with you.",
      langCode,
      { tone: "warm" }
    );
  });

  const togglePopover = (force) => {
    if (!popover || !settingsBtn) return;
    const shouldShow = force !== undefined ? force : popover.classList.contains("hidden");
    popover.classList.toggle("hidden", !shouldShow);
    settingsBtn.setAttribute("aria-expanded", shouldShow ? "true" : "false");
  };

  settingsBtn?.addEventListener("click", (e) => {
    e.stopPropagation();
    populateVoices();
    togglePopover();
  });

  drawer.addEventListener("click", (e) => {
    if (e.target === drawer) {
      drawer.classList.add("hidden");
      togglePopover(false);
      return;
    }
    if (popover && !popover.classList.contains("hidden") && !popover.contains(e.target) && !settingsBtn?.contains(e.target)) {
      togglePopover(false);
    }
  });

  const renderMessages = () => {
    const hasChat = chatHistory.length > 0 || isSending;
    if (welcomeEl) welcomeEl.classList.toggle("hidden", hasChat);
    msgBox.classList.toggle("hidden", !hasChat);
    if (homeBtn) homeBtn.classList.toggle("hidden", !hasChat);

    if (!hasChat) {
      msgBox.innerHTML = "";
      return;
    }

    const lastIdx = chatHistory.length - 1;
    msgBox.innerHTML =
      `<div class="asst-chat-chips">
        <button class="chip-btn" data-chip-cmd="Start the guided tour" type="button">Guide Tour</button>
        <button class="chip-btn" data-chip-cmd="Someone sent me a suspicious message — is it a scam?" type="button">Scam Check</button>
        <button class="chip-btn" data-chip-cmd="Weather in Baraut today" type="button">Weather</button>
        <button class="chip-btn" data-chip-cmd="Summarize my full workspace status" type="button">Status</button>
      </div>` +
      chatHistory
        .map(
          (m, idx) => `
          <div class="asst-msg ${m.role === "user" ? "asst-user" : "asst-bot"}">
            <div class="asst-bubble">
              <div style="white-space:pre-wrap;line-height:1.48;">${m.role === "assistant" ? renderSafeMarkdown(m.text) : esc(m.text)}</div>
              ${
                m.executed?.length
                  ? `<div class="asst-chips-row">
                      ${m.executed.map((ex) => `<span class="badge badge-ok">✓ ${esc(ex)}</span>`).join("")}
                    </div>`
                  : ""
              }
              ${
                m.sources_used?.length
                  ? `<div class="asst-sources-row">
                      ${m.sources_used.slice(0, 4).map((s) => `<span class="asst-source-pill">${esc(s)}</span>`).join("")}
                    </div>`
                  : ""
              }
              ${
                m.citations?.length
                  ? `<div class="asst-citations-grid">
                      ${m.citations
                        .map((c) => {
                          const safe = safeHttpsUrl(c.url);
                          return safe
                            ? `<a class="asst-cite-link" href="${esc(safe)}" target="_blank" rel="noopener noreferrer">↗ ${esc(c.title)}</a>`
                            : "";
                        })
                        .join("")}
                    </div>`
                  : ""
              }
              ${
                m.role === "assistant" && idx === lastIdx && !isSending && m.suggested_replies?.length
                  ? `<div class="asst-reply-chips">
                      ${m.suggested_replies
                        .map((r) => `<button class="asst-reply-chip" data-chip-cmd="${esc(r)}" type="button">${esc(r)}</button>`)
                        .join("")}
                    </div>`
                  : ""
              }
              ${
                m.role === "assistant"
                  ? `<div style="margin-top:0.42rem;">
                      <button class="chip-btn asst-speak-btn" data-msg-idx="${idx}" type="button">▶ Listen</button>
                    </div>`
                  : ""
              }
            </div>
          </div>
        `
        )
        .join("") +
      (isSending
        ? `<div class="asst-msg asst-bot"><div class="asst-bubble asst-thinking"><span>Searching live world knowledge & verifying sources</span><span class="asst-dots" aria-hidden="true">...</span></div></div>`
        : "");

    msgBox.scrollTop = msgBox.scrollHeight;

    msgBox.querySelectorAll(".asst-speak-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = chatHistory[Number(btn.getAttribute("data-msg-idx"))];
        if (!item) return;
        const ctx = getCtx();
        speakText(item.text, ctx.lang === "hi" ? "hi-IN" : "en-IN", { tone: item.tone || "warm" });
      });
    });

    msgBox.querySelectorAll("[data-chip-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => sendMessage(btn.getAttribute("data-chip-cmd") || ""));
    });
  };

  const openDrawer = () => {
    populateVoices();
    togglePopover(false);
    renderMessages();
    drawer.classList.remove("hidden");
    inputEl?.focus();
  };

  const closeDrawer = () => {
    togglePopover(false);
    drawer.classList.add("hidden");
  };

  fab?.addEventListener("click", openDrawer);
  headerBtn?.addEventListener("click", openDrawer);
  closeBtn?.addEventListener("click", closeDrawer);
  homeBtn?.addEventListener("click", () => {
    chatHistory = [];
    pendingEnquiry = null;
    isSending = false;
    togglePopover(false);
    renderMessages();
  });

  const sendMessage = async (textOverride = "") => {
    if (isSending) return;
    const msg = (textOverride || inputEl.value).trim();
    if (!msg) return;
    if (!textOverride) inputEl.value = "";
    togglePopover(false);

    // Send up to last 8 turns as memory context BEFORE appending current turn
    const historySnapshot = chatHistory.slice(-8).map((m) => ({ role: m.role, text: m.text }));

    chatHistory.push({ role: "user", text: msg, executed: [], citations: [], sources_used: [], suggested_replies: [] });
    isSending = true;
    renderMessages();

    const ctx = getCtx();
    try {
      const res = await apiRequest("/api/assistant/chat", {
        method: "POST",
        body: JSON.stringify({
          message: msg,
          context: {
            allow_web: Boolean(webToggleEl?.checked ?? true),
            mode: ctx.mode,
            lang: ctx.lang,
            pending_enquiry: pendingEnquiry,
            history: historySnapshot,
          },
        }),
      });
      pendingEnquiry = res.pending_enquiry || null;
      chatHistory.push({
        role: "assistant",
        text: res.reply || "Done.",
        tone: res.tone || "warm",
        executed: res.executed || [],
        sources_used: res.sources_used || res.data?.sources_used || [],
        citations: res.citations || [],
        suggested_replies: res.suggested_replies || [],
      });
      isSending = false;
      renderMessages();

      if (res.refresh_needed) {
        await ctx.refresh();
      }
      if (res.actions?.length) {
        await executeAssistantActions(res.actions, ctx);
      }
      if (
        autoSpeakEl?.checked &&
        res.reply &&
        !(res.actions || []).some((a) => a.type === "read_aloud" || a.type === "stop_reading" || a.type === "start_guide_tour")
      ) {
        speakText(res.reply, ctx.lang === "hi" ? "hi-IN" : "en-IN", { tone: res.tone || "warm" });
      }
    } catch (err) {
      isSending = false;
      chatHistory.push({
        role: "assistant",
        text: `Unable to process request: ${err.message}`,
        tone: "alert",
        executed: [],
        sources_used: [],
        citations: [],
        suggested_replies: [],
      });
      renderMessages();
    }
  };

  sendBtn?.addEventListener("click", () => sendMessage());
  inputEl?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  });

  micBtn?.addEventListener("click", () => {
    const ctx = getCtx();
    startVoiceInput(
      (transcript) => {
        inputEl.value = transcript;
        ctx.toast("Voice captured — sending to Raksha Mitra!");
        sendMessage(transcript);
      },
      (errMsg) => ctx.toast(errMsg),
      ctx.lang === "hi" ? "hi-IN" : "en-IN"
    );
  });

  drawer.querySelectorAll("[data-asst-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => sendMessage(btn.getAttribute("data-asst-prompt") || ""));
  });

  drawer.querySelectorAll("[data-asst-fill]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pref = btn.getAttribute("data-asst-fill") || "";
      if (inputEl) {
        inputEl.value = pref;
        inputEl.focus();
      }
      getCtx().toast("Paste the suspicious SMS or link and press Send!");
    });
  });

  renderMessages();
}