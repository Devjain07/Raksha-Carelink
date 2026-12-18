import { apiRequest, esc, setCurrentSpaceId } from "./api.js";
import {
  getVoicePrefs,
  listVoicesForLang,
  saveVoicePrefs,
  speakText,
  startVoiceInput,
  stopSpeaking,
} from "./voice.js";

const INITIAL_WELCOME =
  "Namaste! I am Raksha Mitra, your RakshaCareLink AI Assistant. I know every feature in this app, can fetch live health and cyber-safety knowledge from the internet, and can run actions for you directly—like scanning scams/UPI links, sending Silent SOS, arming safety timers, finding hospitals, logging vitals, switching to Hindi, or reading any screen aloud.";

let chatHistory = [
  {
    role: "assistant",
    text: INITIAL_WELCOME,
    executed: [],
    citations: [],
  },
];

function safeHttpsUrl(url) {
  const s = String(url || "").trim();
  return s.startsWith("https://") ? s : "";
}

async function executeAssistantActions(actions, ctx) {
  for (const act of actions || []) {
    if (act.type === "navigate" && act.mode) {
      ctx.setMode(act.mode);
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
  const msgBox = document.getElementById("asst-messages");
  const inputEl = document.getElementById("asst-input");
  const sendBtn = document.getElementById("asst-send");
  const micBtn = document.getElementById("asst-mic");
  const autoSpeakEl = document.getElementById("asst-auto-speak");
  const webToggleEl = document.getElementById("asst-web-toggle");
  const voiceSelectEl = document.getElementById("asst-voice-select");
  const rateSelectEl = document.getElementById("asst-rate-select");
  const testVoiceBtn = document.getElementById("asst-test-voice");

  if (!drawer || !msgBox) return;

  const populateVoices = () => {
    if (!voiceSelectEl) return;
    const ctx = getCtx();
    const langCode = ctx.lang === "hi" ? "hi-IN" : "en-IN";
    const voices = listVoicesForLang(langCode);
    const prefs = getVoicePrefs();
    voiceSelectEl.innerHTML =
      `<option value="">Auto Best Natural Female Voice</option>` +
      voices
        .slice(0, 14)
        .map(
          (v) =>
            `<option value="${esc(v.name)}" ${prefs.voiceName === v.name ? "selected" : ""}>${esc(v.name)} (${esc(v.lang)})</option>`
        )
        .join("");
    if (rateSelectEl) {
      rateSelectEl.value = String(prefs.rate || 0.96);
    }
  };

  if ("speechSynthesis" in window && "onvoiceschanged" in window.speechSynthesis) {
    window.speechSynthesis.addEventListener("voiceschanged", populateVoices);
  }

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
  if (testVoiceBtn) {
    testVoiceBtn.addEventListener("click", () => {
      const ctx = getCtx();
      const langCode = ctx.lang === "hi" ? "hi-IN" : "en-IN";
      speakText(
        ctx.lang === "hi"
          ? "नमस्ते, मैं रक्षा मित्र हूँ। आपकी आवाज़ स्पष्ट और प्राकृतिक रूप से सेट है।"
          : "Hello! I am Raksha Mitra. Your natural Read Aloud voice is clear and ready.",
        langCode
      );
    });
  }

  const renderMessages = () => {
    msgBox.innerHTML = chatHistory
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
                    <button class="chip-btn asst-speak-btn" data-msg-idx="${idx}" type="button">🔊 Listen</button>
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
  };

  const openDrawer = () => {
    populateVoices();
    renderMessages();
    drawer.classList.remove("hidden");
    inputEl?.focus();
  };

  const closeDrawer = () => {
    drawer.classList.add("hidden");
  };

  if (fab) fab.addEventListener("click", openDrawer);
  if (headerBtn) headerBtn.addEventListener("click", openDrawer);
  if (closeBtn) closeBtn.addEventListener("click", closeDrawer);

  const sendMessage = async (textOverride = "") => {
    const msg = (textOverride || inputEl.value).trim();
    if (!msg) return;
    if (!textOverride) inputEl.value = "";
    chatHistory.push({ role: "user", text: msg, executed: [], citations: [] });
    renderMessages();

    const ctx = getCtx();
    try {
      const res = await apiRequest("/api/assistant/chat", {
        method: "POST",
        body: JSON.stringify({
          message: msg,
          context: { allow_web: Boolean(webToggleEl?.checked ?? true), mode: ctx.mode, lang: ctx.lang },
        }),
      });
      chatHistory.push({
        role: "assistant",
        text: res.reply || "Done.",
        executed: res.executed || [],
        citations: res.citations || [],
      });
      renderMessages();

      if (res.refresh_needed) {
        await ctx.refresh();
      }
      if (res.actions?.length) {
        await executeAssistantActions(res.actions, ctx);
      }
      if (autoSpeakEl?.checked && res.reply && !(res.actions || []).some((a) => a.type === "read_aloud" || a.type === "stop_reading")) {
        speakText(res.reply, ctx.lang === "hi" ? "hi-IN" : "en-IN");
      }
    } catch (err) {
      chatHistory.push({
        role: "assistant",
        text: `Unable to process request: ${err.message}`,
        executed: [],
        citations: [],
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

  renderMessages();
}
