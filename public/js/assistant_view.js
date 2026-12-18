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
const DEFAULT_PLACEHOLDER = "Ask Raksha Mitra anything...";

function safeHttpsUrl(url) {
  const s = String(url || "").trim();
  return s.startsWith("https://") ? s : "";
}

async function executeAssistantActions(actions, ctx) {
  for (const act of actions || []) {
    if (act.type === "navigate" && act.mode) {
      ctx.setMode(act.mode);
    } else if (act.type === "start_tour" && ctx.startGuidedTour) {
      ctx.startGuidedTour({ topic: act.topic || "" });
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
  const toneSelectEl = document.getElementById("asst-tone-select");
  const testVoiceBtn = document.getElementById("asst-test-voice");

  if (!drawer || !msgBox) return;

  apiRequest("/api/assistant/capabilities")
    .then((caps) => {
      if (caps && typeof caps.cloud_tts === "boolean") {
        setCloudTtsAvailable(caps.cloud_tts);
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
    if (rateSelectEl) {
      rateSelectEl.value = String(prefs.rate || 0.97);
    }
    if (toneSelectEl) {
      toneSelectEl.value = String(prefs.vocalTone || "warm");
    }
  };

  if ("speechSynthesis" in window && "onvoiceschanged" in window.speechSynthesis) {
    window.speechSynthesis.addEventListener("voiceschanged", populateVoices);
  }

  onSpeechStateChange((speaking) => {
    if (heroEmblem) heroEmblem.classList.toggle("speaking", speaking);
  });

  if (voiceSelectEl) {
    voiceSelectEl.addEventListener("change", () => {
      saveVoicePrefs({ voiceName: voiceSelectEl.value });
    });
  }
  if (rateSelectEl) {
    rateSelectEl.addEventListener("change", () => {
      saveVoicePrefs({ rate: Number(rateSelectEl.value) });
    });
  }
  if (toneSelectEl) {
    toneSelectEl.addEventListener("change", () => {
      saveVoicePrefs({ vocalTone: toneSelectEl.value });
    });
  }
  if (testVoiceBtn) {
    testVoiceBtn.addEventListener("click", () => {
      const ctx = getCtx();
      const langCode = ctx.lang === "hi" ? "hi-IN" : "en-IN";
      speakText(
        ctx.lang === "hi"
          ? "नमस्ते! मैं रक्षा मित्र हूँ, आपकी व्यक्तिगत ए-आई सहायक। क्या आप कोई संदिग्ध लिंक जांचना चाहते हैं, या मैं आपका ऐप टूर शुरू करूँ?"
          : "Hello! I'm Raksha Mitra, your personal companion. Would you like me to check a suspicious link, or start a gentle guided tour of the app?",
        langCode
      );
    });
  }

  const togglePopover = (force) => {
    if (!popover || !settingsBtn) return;
    const shouldShow = force !== undefined ? force : popover.classList.contains("hidden");
    popover.classList.toggle("hidden", !shouldShow);
    settingsBtn.setAttribute("aria-expanded", shouldShow ? "true" : "false");
  };

  if (settingsBtn) {
    settingsBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      populateVoices();
      togglePopover();
    });
  }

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
    const hasChat = chatHistory.length > 0;
    if (welcomeEl) welcomeEl.classList.toggle("hidden", hasChat);
    msgBox.classList.toggle("hidden", !hasChat);
    if (homeBtn) homeBtn.classList.toggle("hidden", !hasChat);

    if (!hasChat) {
      msgBox.innerHTML = "";
      return;
    }

    msgBox.innerHTML =
      `<div class="asst-chat-chips">
        <button class="chip-btn" data-chip-cmd="Start guided app tour" type="button">Guided Tour</button>
        <button class="chip-btn" data-chip-cmd="I got a suspicious message or link, can you check it?" type="button">Check Scam</button>
        <button class="chip-btn" data-chip-cmd="Summarize my full workspace status" type="button">Status</button>
        <button class="chip-btn" data-chip-cmd="Send silent SOS right now" type="button">Silent SOS</button>
        <button class="chip-btn" data-chip-cmd="Verify SHA-256 audit chain" type="button">Verify Audit</button>
      </div>` +
      chatHistory
        .map(
          (m, idx) => `
          <div class="asst-msg ${m.role === "user" ? "asst-user" : "asst-bot"}">
            <div class="asst-bubble">
              <div style="white-space:pre-wrap;">${esc(m.text)}</div>
              ${
                m.executed?.length
                  ? `<div class="asst-chips-row">
                      ${m.executed.map((ex) => `<span class="badge badge-ok">✓ ${esc(ex)}</span>`).join("")}
                    </div>`
                  : ""
              }
              ${
                m.role === "assistant" && idx === chatHistory.length - 1 && m.suggestions?.length
                  ? `<div class="asst-sug-row">
                      ${m.suggestions
                        .map((s) =>
                          s.fill
                            ? `<button class="asst-sug-btn" data-sug-fill="${esc(s.fill)}" type="button">${esc(s.label)}</button>`
                            : `<button class="asst-sug-btn" data-sug-prompt="${esc(s.prompt)}" type="button">${esc(s.label)}</button>`
                        )
                        .join("")}
                    </div>`
                  : ""
              }
              ${
                m.citations?.length
                  ? `<div class="asst-citations">
                      ${m.citations
                        .map((c) => {
                          const safe = safeHttpsUrl(c.url);
                          return safe
                            ? `<a href="${esc(safe)}" target="_blank" rel="noopener noreferrer">🌐 ${esc(c.title)} ↗</a>`
                            : "";
                        })
                        .join(" • ")}
                    </div>`
                  : ""
              }
              ${
                m.role === "assistant"
                  ? `<div style="margin-top:0.4rem;">
                      <button class="chip-btn asst-speak-btn" data-msg-idx="${idx}" type="button">▶ Listen</button>
                    </div>`
                  : ""
              }
            </div>
          </div>
        `
        )
        .join("");

    msgBox.scrollTop = msgBox.scrollHeight;

    msgBox.querySelectorAll(".asst-speak-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = chatHistory[Number(btn.getAttribute("data-msg-idx"))];
        if (!item) return;
        const ctx = getCtx();
        speakText(item.text, ctx.lang === "hi" ? "hi-IN" : "en-IN");
      });
    });

    msgBox.querySelectorAll("[data-chip-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => sendMessage(btn.getAttribute("data-chip-cmd") || ""));
    });

    msgBox.querySelectorAll("[data-sug-prompt]").forEach((btn) => {
      btn.addEventListener("click", () => sendMessage(btn.getAttribute("data-sug-prompt") || ""));
    });

    msgBox.querySelectorAll("[data-sug-fill]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const pref = btn.getAttribute("data-sug-fill") || "";
        if (inputEl) {
          inputEl.value = pref;
          inputEl.focus();
        }
      });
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

  if (fab) fab.addEventListener("click", openDrawer);
  if (headerBtn) headerBtn.addEventListener("click", openDrawer);
  if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
  if (homeBtn) {
    homeBtn.addEventListener("click", () => {
      chatHistory = [];
      pendingEnquiry = null;
      if (inputEl) inputEl.placeholder = DEFAULT_PLACEHOLDER;
      togglePopover(false);
      renderMessages();
    });
  }

  const sendMessage = async (textOverride = "") => {
    const msg = (textOverride || inputEl.value).trim();
    if (!msg) return;
    if (!textOverride) inputEl.value = "";
    togglePopover(false);
    chatHistory.push({ role: "user", text: msg, executed: [], citations: [], suggestions: [] });
    renderMessages();

    const ctx = getCtx();
    const internetApproved = /\b(check across internet|across internet|check online|verify online)\b/i.test(msg);
    try {
      const res = await apiRequest("/api/assistant/chat", {
        method: "POST",
        body: JSON.stringify({
          message: msg,
          context: {
            allow_web: Boolean(webToggleEl?.checked ?? true),
            internet_check_approved: internetApproved,
            mode: ctx.mode,
            lang: ctx.lang,
            pending_enquiry: pendingEnquiry,
            history: chatHistory.slice(-6).map((m) => ({ role: m.role, text: m.text })),
          },
        }),
      });
      pendingEnquiry = res.pending_enquiry || null;
      if (inputEl) {
        inputEl.placeholder = res.input_placeholder || DEFAULT_PLACEHOLDER;
      }
      chatHistory.push({
        role: "assistant",
        text: res.reply || "Done.",
        executed: res.executed || [],
        citations: res.citations || [],
        suggestions: res.suggestions || [],
      });
      renderMessages();

      if (res.refresh_needed) {
        await ctx.refresh();
      }
      if (res.actions?.length) {
        await executeAssistantActions(res.actions, ctx);
      }
      if (autoSpeakEl?.checked && res.reply && !(res.actions || []).some((a) => a.type === "read_aloud" || a.type === "stop_reading" || a.type === "start_tour")) {
        speakText(res.reply, ctx.lang === "hi" ? "hi-IN" : "en-IN");
      }
    } catch (err) {
      chatHistory.push({
        role: "assistant",
        text: `Unable to process request: ${err.message}`,
        executed: [],
        citations: [],
        suggestions: [],
      });
      renderMessages();
    }
  };

  if (sendBtn) sendBtn.addEventListener("click", () => sendMessage());
  if (inputEl) {
    inputEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
      }
    });
  }

  if (micBtn) {
    micBtn.addEventListener("click", () => {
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
  }

  drawer.querySelectorAll("[data-asst-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      sendMessage(btn.getAttribute("data-asst-prompt") || "");
    });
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
