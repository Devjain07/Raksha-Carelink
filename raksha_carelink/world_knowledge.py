"""Parallel multi-source world knowledge, live web search, domain APIs & safe calculator (zero pip dependencies)."""

from __future__ import annotations

import ast
import concurrent.futures
import json
import math
import operator
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "RakshaCareLink-WorldKnowledge/2.0 (+https://github.com/Devjain07/Raksha-Carelink)"

# Common currency names / symbols mapped to ISO-4217 codes for live Frankfurter v2 conversion
CURRENCY_ALIASES: dict[str, str] = {
    "usd": "USD", "dollar": "USD", "dollars": "USD", "$": "USD",
    "inr": "INR", "rupee": "INR", "rupees": "INR", "rs": "INR", "₹": "INR",
    "eur": "EUR", "euro": "EUR", "euros": "EUR", "€": "EUR",
    "gbp": "GBP", "pound": "GBP", "pounds": "GBP", "£": "GBP",
    "jpy": "JPY", "yen": "JPY", "¥": "JPY",
    "aed": "AED", "dirham": "AED", "dirhams": "AED",
    "cad": "CAD", "aud": "AUD", "sgd": "SGD", "chf": "CHF", "cny": "CNY", "sar": "SAR",
}

WMO_WEATHER_CODES: dict[int, str] = {
    0: "Clear sky", 1: "Mainly clear", 2: "Partly cloudy", 3: "Overcast",
    45: "Foggy", 48: "Depositing rime fog",
    51: "Light drizzle", 53: "Moderate drizzle", 55: "Dense drizzle",
    61: "Slight rain", 63: "Moderate rain", 65: "Heavy rain",
    71: "Slight snow", 73: "Moderate snow", 75: "Heavy snow",
    80: "Slight rain showers", 81: "Moderate rain showers", 82: "Violent rain showers",
    95: "Thunderstorm", 96: "Thunderstorm with slight hail", 99: "Thunderstorm with heavy hail",
}

# Safe arithmetic operators for built-in AST calculator (zero eval())
_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_SAFE_FUNCS = {"sqrt": math.sqrt, "abs": abs, "round": round}


def redact_sensitive_ids_for_external(text: str) -> str:
    """Mask government ID-like 12-digit patterns, card numbers, and secrets before calling external APIs."""
    cleaned = str(text or "")
    # Mask 12-digit grouped/ungrouped numeric IDs (prevents leaking Aadhaar/national IDs externally)
    cleaned = re.sub(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b", "[REDACTED-ID]", cleaned)
    # Mask 13-19 digit payment-card-like sequences
    cleaned = re.sub(r"\b(?:\d[\s\-]?){13,19}\b", "[REDACTED-CARD]", cleaned)
    # Mask CVV/PIN values explicitly labeled in text
    cleaned = re.sub(r"(?i)\b(otp|cvv|mpin|upi\s*pin|atm\s*pin)\s*(?:is|=|:)?\s*\d{3,8}\b", r"\1 [REDACTED]", cleaned)
    return cleaned


def _safe_https(url: str) -> str:
    s = str(url or "").strip()
    return s if s.startswith("https://") else ""


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: float = 3.2) -> Any:
    if not url.startswith("https://"):
        raise ValueError("Only HTTPS upstream endpoints are permitted")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 3.8) -> Any:
    if not url.startswith("https://"):
        raise ValueError("Only HTTPS upstream endpoints are permitted")
    hdrs = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json",
        **(headers or {}),
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _strip_html(raw: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(raw or ""))).strip()


def _extract_topic(query: str) -> str:
    q = str(query or "").strip()
    q = re.sub(
        r"^(?:hey\s+raksha\s+mitra|raksha\s+mitra|assistant|please|can\s+you|could\s+you|would\s+you|"
        r"tell\s+me\s+(?:about)?|explain|search\s+(?:the\s+)?(?:web|internet|online|google)\s+(?:for|about)?|"
        r"look\s+up|find\s+out|what\s+(?:is|are|was|were)|who\s+(?:is|are|was|were)|where\s+(?:is|are)|"
        r"when\s+(?:is|was|did)|how\s+(?:does|do|to|much|many)|define|meaning\s+of|info\s+(?:on|about))\s+",
        "",
        q,
        flags=re.I,
    )
    q = re.sub(r"[?!.]+$", "", q).strip()
    return q[:140]


def get_knowledge_provider_status() -> dict[str, Any]:
    """Return active web-search and grounded-AI engines (never exposes secret values)."""
    search_apis: list[str] = []
    if os.environ.get("TAVILY_API_KEY", "").strip():
        search_apis.append("Tavily Search")
    if os.environ.get("SERPER_API_KEY", "").strip():
        search_apis.append("Serper (Google JSON)")
    if os.environ.get("EXA_API_KEY", "").strip():
        search_apis.append("Exa Neural Search")
    if os.environ.get("BRAVE_API_KEY", "").strip():
        search_apis.append("Brave Search")

    llm_providers: list[str] = []
    if os.environ.get("GEMINI_API_KEY", "").strip():
        llm_providers.append(f"Gemini ({os.environ.get('GEMINI_MODEL', 'gemini-4-hydrogen').strip()} + Google Search Grounding)")
    if os.environ.get("OPENAI_API_KEY", "").strip():
        llm_providers.append(f"OpenAI Responses ({os.environ.get('OPENAI_MODEL', 'gpt-6.1-sol').strip()} + web_search)")
    if os.environ.get("PERPLEXITY_API_KEY", "").strip():
        llm_providers.append("Perplexity Agent API (/v1/agent)")

    return {
        "grounded_llms": llm_providers,
        "premium_search_apis": search_apis,
        "free_live_apis": [
            "Wikipedia (EN + HI)",
            "Wikidata",
            "DuckDuckGo Instant Answer",
            "Open-Meteo Weather",
            "Frankfurter v2 Currency",
            "openFDA Drug Labels",
            "Europe PMC Research",
            "Open Library Books",
            "REST Countries",
            "Built-in Safe Calculator",
        ],
        "has_frontier_llm": bool(llm_providers),
    }


# ---------------------------------------------------------------------------
# 1. Safe Built-in Calculator & Unit Converter (Zero API calls, zero eval())
# ---------------------------------------------------------------------------

def _eval_ast(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval_ast(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left = _eval_ast(node.left)
        right = _eval_ast(node.right)
        if isinstance(node.op, ast.Pow) and abs(right) > 100:
            raise ValueError("Exponent too large")
        return float(_BIN_OPS[type(node.op)](left, right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return float(_UNARY_OPS[type(node.op)](_eval_ast(node.operand)))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS:
        args = [_eval_ast(a) for a in node.args[:2]]
        return float(_SAFE_FUNCS[node.func.id](*args))
    raise ValueError("Unsupported expression")


def try_safe_calculation(query: str) -> dict[str, Any] | None:
    """Compute percentages, arithmetic, or common unit conversions safely."""
    raw = str(query or "").strip()
    low = raw.lower()

    # Percentage: "what is 18% of 4500"
    pct_m = re.search(r"(\d+(?:\.\d+)?)\s*%\s*of\s*₹?\s*([\d,]+(?:\.\d+)?)", low)
    if pct_m:
        pct = float(pct_m.group(1))
        base = float(pct_m.group(2).replace(",", ""))
        val = (pct / 100.0) * base
        return {
            "source": "Built-in Calculator",
            "title": f"{pct:g}% of {base:,.2f}",
            "summary": f"{pct:g}% of {base:,.2f} is {val:,.4g}.",
            "url": "",
        }

    # Unit conversions
    conv_m = re.search(
        r"(-?\d+(?:\.\d+)?)\s*°?\s*(f|fahrenheit|c|celsius|km|miles?|mi|kg|lbs?|pounds?|cm|inch(?:es)?|feet|ft)\s+(?:to|in|into)\s+(f|fahrenheit|c|celsius|km|miles?|mi|kg|lbs?|pounds?|cm|inch(?:es)?|feet|ft)\b",
        low,
    )
    if conv_m:
        val = float(conv_m.group(1))
        u1 = conv_m.group(2).rstrip("s")
        u2 = conv_m.group(3).rstrip("s")
        norm = {"fahrenheit": "f", "celsius": "c", "mile": "mi", "lb": "lb", "pound": "lb", "inche": "inch", "feet": "ft"}
        a, b = norm.get(u1, u1), norm.get(u2, u2)
        out: float | None = None
        if (a, b) == ("f", "c"):
            out = (val - 32) * 5 / 9
        elif (a, b) == ("c", "f"):
            out = (val * 9 / 5) + 32
        elif (a, b) == ("km", "mi"):
            out = val * 0.621371
        elif (a, b) == ("mi", "km"):
            out = val / 0.621371
        elif (a, b) == ("kg", "lb"):
            out = val * 2.20462
        elif (a, b) == ("lb", "kg"):
            out = val / 2.20462
        elif (a, b) == ("cm", "inch"):
            out = val / 2.54
        elif (a, b) == ("inch", "cm"):
            out = val * 2.54
        elif (a, b) == ("ft", "cm"):
            out = val * 30.48
        elif (a, b) == ("cm", "ft"):
            out = val / 30.48
        if out is not None:
            return {
                "source": "Built-in Unit Converter",
                "title": f"{val:g} {a.upper()} to {b.upper()}",
                "summary": f"{val:g} {a.upper()} = {out:,.2f} {b.upper()}.",
                "url": "",
            }

    # Pure arithmetic expression
    expr = re.sub(r"^(?:calculate|compute|what\s+is|solve|eval)\s+", "", raw, flags=re.I)
    expr = expr.replace("×", "*").replace("÷", "/").replace("^", "**").replace(",", "").rstrip("?=").strip()
    if re.fullmatch(r"[\d\s+\-*/().%sqrtabound]+", expr, re.I) and re.search(r"[\+\-\*/]", expr) and re.search(r"\d", expr):
        try:
            tree = ast.parse(expr, mode="eval")
            ans = _eval_ast(tree)
            if math.isfinite(ans):
                formatted = f"{int(ans):,}" if ans.is_integer() and abs(ans) < 1e15 else f"{ans:,.6g}"
                return {
                    "source": "Built-in Calculator",
                    "title": f"Calculation: {expr}",
                    "summary": f"{expr} = {formatted}",
                    "url": "",
                }
        except (ValueError, SyntaxError, ZeroDivisionError, OverflowError):
            return None
    return None


# ---------------------------------------------------------------------------
# 2. Premium Live Web Search APIs (Auto-activated if Vercel env keys exist)
# ---------------------------------------------------------------------------

def _search_tavily(query: str, timeout: float = 3.8) -> list[dict[str, str]]:
    key = os.environ.get("TAVILY_API_KEY", "").strip()
    if not key:
        return []
    try:
        data = _http_post_json(
            "https://api.tavily.com/search",
            {"query": query, "search_depth": "basic", "max_results": 5, "include_answer": True},
            headers={"Authorization": f"Bearer {key}"},
            timeout=timeout,
        )
        out: list[dict[str, str]] = []
        ans = str(data.get("answer") or "").strip()
        if ans:
            out.append({"source": "Tavily Web Answer", "title": "Live Web Summary", "summary": ans[:750], "url": ""})
        for r in (data.get("results") or [])[:4]:
            u = _safe_https(r.get("url", ""))
            snip = _strip_html(r.get("content", ""))
            if snip:
                out.append({"source": "Tavily Search", "title": str(r.get("title") or "Web Result")[:120], "summary": snip[:450], "url": u})
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_serper(query: str, is_hi: bool = False, timeout: float = 3.6) -> list[dict[str, str]]:
    key = os.environ.get("SERPER_API_KEY", "").strip()
    if not key:
        return []
    try:
        data = _http_post_json(
            "https://google.serper.dev/search",
            {"q": query, "gl": "in", "hl": "hi" if is_hi else "en", "num": 5},
            headers={"X-API-KEY": key},
            timeout=timeout,
        )
        out: list[dict[str, str]] = []
        ab = data.get("answerBox") or {}
        if ab.get("answer") or ab.get("snippet"):
            out.append({
                "source": "Google Search (Serper)",
                "title": str(ab.get("title") or "Direct Answer")[:120],
                "summary": _strip_html(ab.get("answer") or ab.get("snippet") or "")[:550],
                "url": _safe_https(ab.get("link", "")),
            })
        kg = data.get("knowledgeGraph") or {}
        if kg.get("description"):
            out.append({
                "source": "Google Knowledge Graph",
                "title": str(kg.get("title") or query)[:120],
                "summary": _strip_html(kg.get("description", ""))[:500],
                "url": _safe_https(kg.get("website", "")),
            })
        for item in (data.get("organic") or [])[:4]:
            snip = _strip_html(item.get("snippet", ""))
            if snip:
                out.append({
                    "source": "Google Search (Serper)",
                    "title": str(item.get("title") or "Web Result")[:120],
                    "summary": snip[:380],
                    "url": _safe_https(item.get("link", "")),
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_exa(query: str, timeout: float = 3.8) -> list[dict[str, str]]:
    key = os.environ.get("EXA_API_KEY", "").strip()
    if not key:
        return []
    try:
        data = _http_post_json(
            "https://api.exa.ai/search",
            {"query": query, "type": "auto", "numResults": 4, "contents": {"highlights": True}},
            headers={"x-api-key": key},
            timeout=timeout,
        )
        out: list[dict[str, str]] = []
        for r in (data.get("results") or [])[:4]:
            highlights = r.get("highlights") or []
            snip = " ".join(_strip_html(h) for h in highlights[:2]) if highlights else _strip_html(r.get("text", ""))
            if snip:
                out.append({
                    "source": "Exa Neural Search",
                    "title": str(r.get("title") or "Web Source")[:120],
                    "summary": snip[:450],
                    "url": _safe_https(r.get("url", "")),
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_brave(query: str, is_hi: bool = False, timeout: float = 3.5) -> list[dict[str, str]]:
    key = os.environ.get("BRAVE_API_KEY", "").strip()
    if not key:
        return []
    try:
        lang_param = "hi" if is_hi else "en"
        url = f"https://api.search.brave.com/res/v1/web/search?q={urllib.parse.quote(query)}&count=5&search_lang={lang_param}"
        data = _http_get_json(url, headers={"X-Subscription-Token": key}, timeout=timeout)
        out: list[dict[str, str]] = []
        for r in ((data.get("web") or {}).get("results") or [])[:4]:
            snip = _strip_html(r.get("description", ""))
            if snip:
                out.append({
                    "source": "Brave Search",
                    "title": str(r.get("title") or "Web Result")[:120],
                    "summary": snip[:380],
                    "url": _safe_https(r.get("url", "")),
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


# ---------------------------------------------------------------------------
# 3. Zero-Key Public Global Knowledge & Live Data APIs
# ---------------------------------------------------------------------------

def _search_wikipedia(topic: str, lang: str = "en", timeout: float = 3.0) -> list[dict[str, str]]:
    if len(topic) < 2:
        return []
    sub = "hi" if lang == "hi" else "en"
    label = "Wikipedia (हिन्दी)" if sub == "hi" else "Wikipedia Live"
    try:
        os_url = f"https://{sub}.wikipedia.org/w/api.php?action=opensearch&limit=3&namespace=0&format=json&search={urllib.parse.quote(topic)}"
        opensearch = _http_get_json(os_url, timeout=timeout)
        titles = opensearch[1] if isinstance(opensearch, list) and len(opensearch) >= 2 else []
        if not titles:
            return []
        best = str(titles[0]).replace(" ", "_")
        sum_url = f"https://{sub}.wikipedia.org/api/rest_v1/page/summary/{urllib.parse.quote(best)}"
        summary_data = _http_get_json(sum_url, timeout=timeout)
        extract = _strip_html(summary_data.get("extract", ""))
        page_url = _safe_https((summary_data.get("content_urls") or {}).get("desktop", {}).get("page", ""))
        if extract:
            return [{
                "source": label,
                "title": str(summary_data.get("title") or titles[0]),
                "summary": extract[:680],
                "url": page_url,
            }]
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        pass
    return []


def _search_wikidata(topic: str, lang: str = "en", timeout: float = 2.8) -> list[dict[str, str]]:
    if len(topic) < 2:
        return []
    try:
        url = (
            "https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json"
            f"&language={'hi' if lang == 'hi' else 'en'}&limit=2&search={urllib.parse.quote(topic)}"
        )
        data = _http_get_json(url, timeout=timeout)
        out: list[dict[str, str]] = []
        for ent in (data.get("search") or [])[:2]:
            desc = _strip_html(ent.get("description", ""))
            lbl = str(ent.get("label") or topic)
            qid = str(ent.get("id") or "")
            if desc:
                out.append({
                    "source": "Wikidata",
                    "title": lbl,
                    "summary": f"{lbl}: {desc}",
                    "url": _safe_https(f"https://www.wikidata.org/wiki/{qid}") if qid.startswith("Q") else "",
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_ddg(topic: str, timeout: float = 2.8) -> list[dict[str, str]]:
    if len(topic) < 2:
        return []
    try:
        url = f"https://api.duckduckgo.com/?q={urllib.parse.quote(topic)}&format=json&no_html=1&skip_disambig=1"
        ddg = _http_get_json(url, timeout=timeout)
        out: list[dict[str, str]] = []
        abstract = _strip_html(ddg.get("AbstractText", ""))
        if abstract:
            out.append({
                "source": str(ddg.get("AbstractSource") or "DuckDuckGo Instant Answer"),
                "title": str(ddg.get("Heading") or topic),
                "summary": abstract[:600],
                "url": _safe_https(ddg.get("AbstractURL", "")),
            })
        elif ddg.get("RelatedTopics"):
            for rt in ddg["RelatedTopics"][:2]:
                if isinstance(rt, dict) and rt.get("Text"):
                    out.append({
                        "source": "DuckDuckGo",
                        "title": topic,
                        "summary": _strip_html(rt["Text"])[:300],
                        "url": _safe_https(rt.get("FirstURL", "")),
                    })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_weather(query: str, is_hi: bool = False, timeout: float = 3.2) -> list[dict[str, str]]:
    low = query.lower()
    if not re.search(r"\b(weather|temperature|forecast|rain|humidity|climate now|मौसम|तापमान|बारिश)\b", low):
        return []
    city_m = re.search(r"(?:in|at|for|of)\s+([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F\s,]{1,40})", query, re.I)
    city = city_m.group(1).strip(" ?.,!") if city_m else "New Delhi"
    city = re.sub(r"\b(today|tomorrow|now|tonight|right now|weather|forecast|आज|कल)\b", "", city, flags=re.I).strip() or "New Delhi"
    try:
        geo = _http_get_json(
            f"https://geocoding-api.open-meteo.com/v1/search?name={urllib.parse.quote(city)}&count=1&format=json&language={'hi' if is_hi else 'en'}",
            timeout=timeout,
        )
        results = geo.get("results") or []
        if not results:
            return []
        loc = results[0]
        lat, lon = loc["latitude"], loc["longitude"]
        name = ", ".join(x for x in (loc.get("name"), loc.get("admin1"), loc.get("country")) if x)
        wx = _http_get_json(
            f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}"
            "¤t=temperature_2m,relative_humidity_2m,apparent_temperature,wind_speed_10m,weather_code"
            "&daily=temperature_2m_max,temperature_2m_min,precipitation_probability_max&timezone=auto&forecast_days=2",
            timeout=timeout,
        )
        cur = wx.get("current") or {}
        daily = wx.get("daily") or {}
        cond = WMO_WEATHER_CODES.get(int(cur.get("weather_code", -1)), "Variable conditions")
        hi_t = (daily.get("temperature_2m_max") or ["?"])[0]
        lo_t = (daily.get("temperature_2m_min") or ["?"])[0]
        rain_p = (daily.get("precipitation_probability_max") or [0])[0]
        summary = (
            f"Current weather in {name}: {cond}, {cur.get('temperature_2m')}°C "
            f"(feels like {cur.get('apparent_temperature')}°C), Humidity {cur.get('relative_humidity_2m')}%, "
            f"Wind {cur.get('wind_speed_10m')} km/h. Today's range: {lo_t}°C to {hi_t}°C, Rain probability: {rain_p}%."
        )
        return [{"source": "Open-Meteo Live Weather", "title": f"Weather: {name}", "summary": summary, "url": "https://open-meteo.com/"}]
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_currency(query: str, timeout: float = 3.0) -> list[dict[str, str]]:
    m = re.search(
        r"(?:(\d+(?:,\d+)*(?:\.\d+)?)\s*)?(usd|inr|eur|gbp|jpy|aed|cad|aud|sgd|chf|cny|sar|dollars?|rupees?|euros?|pounds?|yen|dirhams?|\$|₹|€|£|¥)\s+(?:to|in|into|=)\s+(usd|inr|eur|gbp|jpy|aed|cad|aud|sgd|chf|cny|sar|dollars?|rupees?|euros?|pounds?|yen|dirhams?|\$|₹|€|£|¥)",
        query.lower(),
    )
    if not m:
        return []
    amt = float((m.group(1) or "1").replace(",", ""))
    base = CURRENCY_ALIASES.get(m.group(2), m.group(2).upper())
    quote = CURRENCY_ALIASES.get(m.group(3), m.group(3).upper())
    if base == quote:
        return []
    try:
        # Frankfurter v2 single-pair endpoint returns {"date": ..., "base": ..., "quote": ..., "rate": ...}
        data = _http_get_json(f"https://api.frankfurter.dev/v2/rate/{base.lower()}/{quote.lower()}", timeout=timeout)
        rate = float(data.get("rate", 0))
        date_str = str(data.get("date") or "latest")
        if rate > 0:
            converted = amt * rate
            return [{
                "source": "Frankfurter v2 Exchange Rates",
                "title": f"{base} → {quote} ({date_str})",
                "summary": f"Official reference rate ({date_str}): 1 {base} ≈ {rate:.4f} {quote}. Therefore {amt:,.2f} {base} ≈ {converted:,.2f} {quote} (bank spreads/fees may apply).",
                "url": "https://frankfurter.dev/",
            }]
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        pass
    return []


def _search_openfda(query: str, timeout: float = 3.2) -> list[dict[str, str]]:
    low = query.lower()
    if not re.search(r"\b(tablet|tab|medicine|medication|drug|side effect|dosage|interaction|warning|purpose|capsule|mg|uses of|paracetamol|metformin|aspirin|clopidogrel|atorvastatin|ibuprofen|amlodipine|insulin|azithromycin|omeprazole|pantoprazole)\b", low):
        return []
    # Extract candidate medicine token
    stop = {"what", "is", "are", "the", "side", "effects", "of", "uses", "tablet", "medicine", "drug", "medication", "for", "can", "i", "take", "with", "about", "tell", "me", "explain", "interaction", "interactions", "warnings", "warning", "dosage", "safe", "to"}
    tokens = [re.sub(r"[^a-zA-Z\-]", "", t) for t in low.split()]
    candidates = [t for t in tokens if len(t) >= 4 and t not in stop]
    if not candidates:
        return []
    drug = candidates[0]
    try:
        q = urllib.parse.quote(f'openfda.generic_name:"{drug}" openfda.brand_name:"{drug}"')
        data = _http_get_json(f"https://api.fda.gov/drug/label.json?search={q}&limit=1", timeout=timeout)
        res = (data.get("results") or [None])[0]
        if not res:
            return []
        parts = []
        for field, label in (("purpose", "Purpose"), ("indications_and_usage", "Uses"), ("warnings", "Warnings"), ("drug_interactions", "Interactions")):
            val = res.get(field)
            if isinstance(val, list) and val:
                parts.append(f"{label}: {_strip_html(val[0])[:220]}")
        if parts:
            return [{
                "source": "openFDA Official Drug Label",
                "title": f"Drug Label: {drug.title()}",
                "summary": " | ".join(parts)[:680] + " (Educational label data — confirm personal dosing with your prescribing doctor.)",
                "url": "https://open.fda.gov/apis/drug/label/",
            }]
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        pass
    return []


def _search_europe_pmc(query: str, timeout: float = 3.2) -> list[dict[str, str]]:
    low = query.lower()
    if not re.search(r"\b(research|study|clinical|trial|symptom|disease|diabetes|hypertension|cancer|cardiac|stroke|infection|treatment|vaccine|medical|medicine|vitamin)\b", low):
        return []
    topic = _extract_topic(query)
    try:
        url = f"https://www.ebi.ac.uk/europepmc/webservices/rest/search?query={urllib.parse.quote(topic)}&format=json&pageSize=2&resultType=lite"
        data = _http_get_json(url, timeout=timeout)
        results = ((data.get("resultList") or {}).get("result") or [])[:2]
        out: list[dict[str, str]] = []
        for r in results:
            title = _strip_html(r.get("title", ""))
            year = str(r.get("pubYear") or "")
            journal = str(r.get("journalTitle") or "Peer-Reviewed Journal")
            pmid = str(r.get("pmid") or "")
            if title:
                out.append({
                    "source": "Europe PMC Research",
                    "title": f"{title[:100]} ({year})",
                    "summary": f"Published in {journal} ({year}): {title}.",
                    "url": _safe_https(f"https://europepmc.org/article/MED/{pmid}") if pmid.isdigit() else "https://europepmc.org/",
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_books(query: str, timeout: float = 2.8) -> list[dict[str, str]]:
    if not re.search(r"\b(book|author|novel|written by|read about|किताब|पुस्तक|लेखक)\b", query.lower()):
        return []
    topic = _extract_topic(re.sub(r"\b(book|novel|author|who wrote)\b", "", query, flags=re.I))
    try:
        url = f"https://openlibrary.org/search.json?q={urllib.parse.quote(topic)}&limit=2&fields=key,title,author_name,first_publish_year"
        data = _http_get_json(url, timeout=timeout)
        out: list[dict[str, str]] = []
        for d in (data.get("docs") or [])[:2]:
            title = str(d.get("title") or "")
            authors = ", ".join((d.get("author_name") or [])[:2]) or "Unknown author"
            yr = str(d.get("first_publish_year") or "")
            key = str(d.get("key") or "")
            if title:
                out.append({
                    "source": "Open Library",
                    "title": title,
                    "summary": f"'{title}' by {authors}" + (f" (first published {yr})." if yr else "."),
                    "url": _safe_https(f"https://openlibrary.org{key}") if key.startswith("/works/") else "https://openlibrary.org/",
                })
        return out
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


def _search_country(query: str, timeout: float = 2.8) -> list[dict[str, str]]:
    m = re.search(r"\b(?:capital|population|currency|language|info(?:rmation)?)\s+(?:of|about)\s+([A-Za-z ]{3,35})", query, re.I)
    if not m:
        return []
    country = m.group(1).strip(" ?.,!")
    try:
        url = f"https://restcountries.com/v3.1/name/{urllib.parse.quote(country)}?fields=name,capital,population,currencies,languages,region,timezones"
        data = _http_get_json(url, timeout=timeout)
        if not isinstance(data, list) or not data:
            return []
        c = data[0]
        cname = (c.get("name") or {}).get("common") or country
        cap = ", ".join(c.get("capital") or ["N/A"])
        pop = int(c.get("population") or 0)
        cur_list = [f"{v.get('name')} ({k})" for k, v in (c.get("currencies") or {}).items()]
        langs = ", ".join(list((c.get("languages") or {}).values())[:4])
        reg = str(c.get("region") or "")
        return [{
            "source": "REST Countries",
            "title": str(cname),
            "summary": f"{cname} ({reg}) — Capital: {cap}; Population: ~{pop:,}; Currency: {', '.join(cur_list) or 'N/A'}; Languages: {langs or 'N/A'}.",
            "url": "",
        }]
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        return []


# ---------------------------------------------------------------------------
# 4. Parallel Orchestrator
# ---------------------------------------------------------------------------

def search_world_knowledge(query: str, is_hi: bool = False, max_total_seconds: float = 4.2) -> dict[str, Any]:
    """
    Query safe local math, live utility APIs, configured web-search APIs, and free encyclopedic APIs
    in parallel. Returns deduplicated snippets, citations, and provider labels.
    """
    safe_query = redact_sensitive_ids_for_external(query).strip()
    topic = _extract_topic(safe_query)

    results: list[dict[str, str]] = []
    calc = try_safe_calculation(safe_query)
    if calc:
        results.append(calc)
        return {
            "found": True,
            "snippets": results,
            "citations": [],
            "sources_used": [calc["source"]],
            "direct_calc": True,
        }

    tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        # Premium real-time web engines if configured on Vercel
        if os.environ.get("TAVILY_API_KEY", "").strip():
            tasks.append(pool.submit(_search_tavily, safe_query))
        if os.environ.get("SERPER_API_KEY", "").strip():
            tasks.append(pool.submit(_search_serper, safe_query, is_hi))
        if os.environ.get("EXA_API_KEY", "").strip():
            tasks.append(pool.submit(_search_exa, safe_query))
        if os.environ.get("BRAVE_API_KEY", "").strip():
            tasks.append(pool.submit(_search_brave, safe_query, is_hi))

        # Intent-specific live zero-key data sources
        tasks.append(pool.submit(_search_weather, safe_query, is_hi))
        tasks.append(pool.submit(_search_currency, safe_query))
        tasks.append(pool.submit(_search_openfda, safe_query))
        tasks.append(pool.submit(_search_europe_pmc, safe_query))
        tasks.append(pool.submit(_search_books, safe_query))
        tasks.append(pool.submit(_search_country, safe_query))

        # Broad encyclopedic zero-key fallbacks (always active)
        if is_hi:
            tasks.append(pool.submit(_search_wikipedia, topic, "hi"))
        tasks.append(pool.submit(_search_wikipedia, topic, "en"))
        tasks.append(pool.submit(_search_wikidata, topic, "hi" if is_hi else "en"))
        tasks.append(pool.submit(_search_ddg, topic))

        try:
            for fut in concurrent.futures.as_completed(tasks, timeout=max_total_seconds):
                try:
                    items = fut.result()
                    if isinstance(items, list):
                        results.extend(items)
                except Exception:
                    continue
        except concurrent.futures.TimeoutError:
            pass

    # Deduplicate by (title, url) while prioritizing live utility / web answers first
    seen_keys: set[str] = set()
    unique_snippets: list[dict[str, str]] = []
    citations: list[dict[str, str]] = []
    sources_used: list[str] = []

    priority = {
        "Open-Meteo Live Weather": 0,
        "Frankfurter v2 Exchange Rates": 0,
        "Tavily Web Answer": 1,
        "Google Search (Serper)": 1,
        "Google Knowledge Graph": 1,
        "Tavily Search": 2,
        "Exa Neural Search": 2,
        "Brave Search": 2,
        "openFDA Official Drug Label": 2,
        "REST Countries": 2,
        "Wikipedia (हिन्दी)": 3,
        "Wikipedia Live": 3,
        "Europe PMC Research": 4,
        "Open Library": 4,
        "DuckDuckGo Instant Answer": 4,
        "Wikidata": 5,
    }
    results.sort(key=lambda x: priority.get(x.get("source", ""), 6))

    for item in results:
        sig = f"{item.get('title', '').lower()}|{item.get('url', '')}"
        if sig in seen_keys or not item.get("summary"):
            continue
        seen_keys.add(sig)
        unique_snippets.append(item)
        src = item.get("source", "")
        if src and src not in sources_used:
            sources_used.append(src)
        safe_u = _safe_https(item.get("url", ""))
        if safe_u and len(citations) < 6 and not any(c["url"] == safe_u for c in citations):
            citations.append({"title": f"{item.get('title') or src} ({src})", "url": safe_u})
        if len(unique_snippets) >= 6:
            break

    return {
        "found": bool(unique_snippets),
        "snippets": unique_snippets,
        "citations": citations,
        "sources_used": sources_used,
        "direct_calc": False,
    }