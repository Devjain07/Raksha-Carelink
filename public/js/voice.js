/**
 * Browser Web Speech API helper for accessibility read-aloud and voice dictation.
 */

export function speakText(text, lang = "en-IN") {
  if (!("speechSynthesis" in window) || !text) return false;
  try {
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text);
    u.lang = lang;
    u.rate = 0.94;
    window.speechSynthesis.speak(u);
    return true;
  } catch {
    return false;
  }
}

export function startVoiceInput(onResult, onError) {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR) {
    if (onError) onError("Voice dictation unavailable in this browser; please type or paste text.");
    return null;
  }
  const rec = new SR();
  rec.lang = "en-IN";
  rec.onresult = (e) => onResult(e.results?.[0]?.[0]?.transcript || "");
  rec.onerror = (e) => onError && onError(`Voice error: ${e.error}`);
  rec.start();
  return rec;
}
