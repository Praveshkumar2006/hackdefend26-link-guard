import html
import os
import re
from datetime import datetime
from zoneinfo import ZoneInfo

import joblib
import pandas as pd
import streamlit as st

from active_defense import SAFE_REPLIES, analyze_tactics, decode_upi_qr_image
from ai_defense import (
    analyze_message_with_gemini,
    build_genai_client,
    build_local_analysis,
    build_local_complaint_summary,
    generate_complaint_summary_with_gemini,
    transcribe_and_analyze_audio,
    triage_steps,
)
from link_checker import check_link_with_virustotal, extract_links

import os
import sys
import json
import subprocess

@st.cache_resource
def ensure_cpp_binary() -> str | None:

    def run_cpp_prefilter(message: str) -> dict:
    binary = ensure_cpp_binary()
    if not binary:
        return {"cpp_score": 0, "entropy": 0.0, "brand": "none", "flags": []}
    try:
        proc = subprocess.run(
            [binary, message],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout.strip())
    except Exception:
        pass
    return {"cpp_score": 0, "entropy": 0.0, "brand": "none", "flags": []}
    
    is_win = sys.platform.startswith("win")
    out_name = "scanner_engine.exe" if is_win else "scanner_engine"
    if not os.path.exists("scanner_engine.cpp"):
        return None
    if not os.path.exists(out_name):
        try:
            subprocess.run(
                ["g++", "-O2", "-std=c++17", "scanner_engine.cpp", "-o", out_name],
                check=True,
                capture_output=True,
                text=True,
            )
        except Exception:
            return None
    return out_name if is_win else f"./{out_name}"

def run_cpp_prefilter(message: str) -> dict:
    binary = ensure_cpp_binary()
    if not binary:
        return {"cpp_score": 0, "entropy": 0.0, "brand": "none", "flags": []}
    try:
        proc = subprocess.run(
            [binary, message],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout.strip())
    except Exception:
        pass
    return {"cpp_score": 0, "entropy": 0.0, "brand": "none", "flags": []}
    
IST = ZoneInfo("Asia/Kolkata")
MAX_AUDIO_BYTES = 15 * 1024 * 1024

st.set_page_config(
    page_title="ScamSathi AI",
    page_icon="shield",
    layout="wide",
    initial_sidebar_state="collapsed",
)


@st.cache_resource
def load_model():
    return joblib.load("model/spam_model_v2.joblib")


model = load_model()

if "history" not in st.session_state:
    st.session_state.history = []
if "draft_message" not in st.session_state:
    st.session_state.draft_message = ""
if "latest_risk_flagged" not in st.session_state:
    st.session_state.latest_risk_flagged = False
if "generated_safe_replies" not in st.session_state:
    st.session_state.generated_safe_replies = False
if "tactic_findings" not in st.session_state:
    st.session_state.tactic_findings = []
if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None
if "audio_result" not in st.session_state:
    st.session_state.audio_result = None
if "complaint_summary" not in st.session_state:
    st.session_state.complaint_summary = ""


def clear_draft_message():
    st.session_state.draft_message = ""
    st.session_state.latest_risk_flagged = False
    st.session_state.generated_safe_replies = False
    st.session_state.analysis_result = None


def get_secret(name, environment_name=None):
    value = os.environ.get(environment_name or name, "").strip()
    if value:
        return value

    try:
        return str(st.secrets.get(name, "")).strip() or None
    except (FileNotFoundError, KeyError, st.errors.StreamlitSecretNotFoundError):
        return None


def get_virustotal_api_key():
    return (
        get_secret("VIRUSTOTAL_API_KEY")
        or get_secret("VT_API_KEY")
    )


def format_ist(value=None):
    value = value or datetime.now(IST)
    return value.astimezone(IST).strftime("%I:%M:%S %p IST")


@st.fragment(run_every="1s")
def render_ist_status():
    st.markdown(
        f'<div class="status-pill"><span class="status-dot"></span> '
        f'LIVE · {format_ist()}</div>',
        unsafe_allow_html=True,
    )


def render_tactic_panel():
    st.subheader("Spot pressure tactics")
    st.write(
        "Paste a suspicious message to highlight pressure tactics. Organization names "
        "can be impersonated; a name in a text is not proof of who sent it."
    )
    tactic_message = st.text_area(
        "Message to check for tactics",
        key="tactic_message",
        placeholder="Paste the message you received...",
        height=150,
    )
    if st.button("Highlight tactics", key="highlight_tactics", type="primary"):
        st.session_state.tactic_findings = analyze_tactics(tactic_message.strip())
        st.session_state.latest_risk_flagged = bool(st.session_state.tactic_findings)
        st.session_state.generated_safe_replies = False

    if st.session_state.tactic_findings:
        badge_colors = {
            "Urgency": "#FFC857",
            "False authority": "#BB91FF",
            "Greed / reward": "#61D8B0",
            "Fear / threat": "#FF898F",
        }
        st.markdown("#### Manipulation signals found")
        for finding in st.session_state.tactic_findings:
            color = badge_colors.get(finding["tactic"], "#B9C9CF")
            label = html.escape(finding["tactic"])
            matches = ", ".join(html.escape(match) for match in finding["matches"])
            explanation = html.escape(finding["explanation"])
            st.markdown(
                f"""
                <div style="border:1px solid #26324B;border-radius:12px;padding:14px;margin:10px 0;background:rgba(19,27,46,.86);backdrop-filter:blur(14px)">
                  <span style="display:inline-block;background:{color};color:#0B0F19;border-radius:999px;padding:5px 10px;font-weight:700;font-size:12px">{label}</span>
                  <div style="margin-top:9px;color:#E2E8F0"><b>Matched:</b> {matches}</div>
                  <div style="margin-top:5px;color:#94A3B8">{explanation}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
    elif st.session_state.get("tactic_message"):
        st.success("No listed pressure tactics were detected. That does not prove the message is safe.")

    st.markdown("#### Official help in India")
    st.markdown(
        "- **Financial cyber fraud:** Call **1930** promptly or report at the "
        "[National Cyber Crime Reporting Portal](https://cybercrime.gov.in/).\n"
        "- **Unsolicited commercial SMS/calls:** Report through **1909** or the "
        "[TRAI website](https://www.trai.gov.in/).\n"
        "- **Banking complaint:** Contact your bank using the number on your card or "
        "official app. For complaints about a regulated entity, use the "
        "[RBI Complaint Management System](https://cms.rbi.org.in/)."
    )
    st.caption(
        "Do not call phone numbers supplied in a suspicious message. Use official "
        "websites or apps you find independently."
    )

    if st.session_state.latest_risk_flagged:
        st.markdown("#### If you choose to reply")
        st.info("The safest option is usually not to respond. Never share personal details, OTPs, or payment information.")
        if st.button("Generate Safe Time-Waster Reply", key="generate_safe_replies"):
            st.session_state.generated_safe_replies = True
        if st.session_state.generated_safe_replies:
            replies = (
                st.session_state.analysis_result.get("replies", [])
                if st.session_state.analysis_result
                else SAFE_REPLIES
            )
            for index, reply in enumerate(replies, start=1):
                st.markdown(f"{index}. {html.escape(reply)}")


st.markdown(
    """
    <style>
    :root {
        --ink: #E2E8F0;
        --muted: #94A3B8;
        --navy: #E2E8F0;
        --teal: #00F5D4;
        --cream: #0B0F19;
        --line: #26324B;
        --white: #131B2E;
    }

    .stApp {
        background:
            radial-gradient(circle at 92% 4%, rgba(0, 245, 212, 0.12), transparent 22rem),
            linear-gradient(180deg, #0B0F19 0%, #101729 100%);
        color: var(--ink);
        font-family: "DM Sans", sans-serif;
    }

    [data-testid="stHeader"] {
        background: rgba(11, 15, 25, 0.92);
    }

    [data-testid="stToolbar"], #MainMenu, footer {
        visibility: hidden;
    }

    [data-testid="stAppViewContainer"], [data-testid="stMain"] {
        background: transparent;
        color: var(--ink);
    }

    .stMarkdown, .stText, .stCaptionContainer, label,
    [data-testid="stWidgetLabel"] p {
        color: var(--ink);
    }

    .block-container {
        max-width: 1180px;
        padding-top: 2.1rem;
        padding-bottom: 3.5rem;
    }

    .topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 2.1rem;
        min-height: 52px;
    }

    .brand {
        display: flex;
        align-items: center;
        gap: 11px;
        font-family: "Manrope", sans-serif;
        font-size: 20px;
        font-weight: 800;
        color: var(--navy);
    }

    .brand-mark {
        width: 42px;
        height: 42px;
        display: grid;
        place-items: center;
        border-radius: 13px;
        background: #00F5D4;
        color: #0B0F19;
        box-shadow: 0 8px 20px rgba(0, 0, 0, 0.28);
    }

    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        border: 1px solid rgba(0, 245, 212, 0.32);
        background: rgba(19, 27, 46, 0.74);
        backdrop-filter: blur(12px);
        border-radius: 999px;
        padding: 8px 13px;
        color: #C8D7E4;
        font-size: 13px;
        font-weight: 600;
    }

    .status-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #00F5D4;
        box-shadow: 0 0 0 4px rgba(0, 245, 212, 0.14);
    }

    .hero {
        display: grid;
        grid-template-columns: 1.15fr 0.85fr;
        gap: 28px;
        align-items: center;
        margin-bottom: 24px;
    }

    .eyebrow {
        color: var(--teal);
        font-size: 12px;
        font-weight: 800;
        letter-spacing: 0.13em;
        text-transform: uppercase;
        margin-bottom: 10px;
    }

    .hero h1 {
        font-family: "Manrope", sans-serif;
        color: var(--navy);
        font-size: clamp(38px, 5vw, 62px);
        line-height: 1.02;
        letter-spacing: -0.04em;
        margin: 0 0 16px 0;
    }

    .hero-copy {
        max-width: 610px;
        color: var(--muted);
        font-size: 17px;
        line-height: 1.65;
        margin: 0;
    }

    .trust-card {
        background: rgba(19, 27, 46, 0.74);
        border: 1px solid var(--line);
        border-radius: 20px;
        padding: 22px;
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        box-shadow: 0 16px 40px rgba(0, 0, 0, 0.28);
        backdrop-filter: blur(14px);
    }

    .trust-item {
        text-align: center;
        border-right: 1px solid var(--line);
        padding: 4px 12px;
    }

    .trust-item:last-child {
        border-right: 0;
    }

    .trust-value {
        display: block;
        color: var(--navy);
        font-family: "Manrope", sans-serif;
        font-size: 22px;
        font-weight: 800;
        line-height: 1.1;
    }

    .trust-label {
        display: block;
        color: var(--muted);
        font-size: 12px;
        margin-top: 7px;
    }

    .scanner-card, .history-card {
        border: 1px solid rgba(148, 163, 184, 0.18);
        background: rgba(19, 27, 46, 0.72);
        border-radius: 22px;
        box-shadow: 0 18px 50px rgba(0, 0, 0, 0.28);
        backdrop-filter: blur(16px);
    }

    .scanner-card {
        padding: 26px;
    }

    .history-card {
        padding: 18px 22px;
    }

    .section-heading {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 16px;
        margin-bottom: 16px;
    }

    .section-heading h2 {
        color: var(--navy);
        font-family: "Manrope", sans-serif;
        font-size: 21px;
        margin: 0 0 4px 0;
    }

    .section-heading p {
        color: var(--muted);
        font-size: 13px;
        margin: 0;
    }

    .step {
        flex: 0 0 auto;
        width: 30px;
        height: 30px;
        display: grid;
        place-items: center;
        border-radius: 50%;
        background: #17273D;
        color: var(--teal);
        font-size: 12px;
        font-weight: 800;
    }

    div[data-testid="stTextArea"] textarea {
        border: 1.5px solid #34435E;
        border-radius: 14px;
        background: #0B0F19;
        color: var(--ink);
        min-height: 178px;
        font-size: 15px;
        padding: 14px 15px;
        transition: border-color 0.18s, box-shadow 0.18s;
    }

    div[data-testid="stTextArea"] textarea:focus {
        border-color: #00F5D4;
        box-shadow: 0 0 0 3px rgba(0, 245, 212, 0.14);
    }

    div[data-testid="stTextArea"] label {
        color: var(--ink);
        font-weight: 700;
    }

    div[data-testid="stButton"] button {
        min-height: 46px;
        border-radius: 12px;
        border: 1px solid #34435E;
        background: #172238;
        color: var(--ink);
        font-weight: 700;
        box-shadow: none;
    }

    div[data-testid="stButton"] button:hover {
        border-color: #00F5D4;
        background: #1A2B43;
        color: var(--ink);
    }

    .analyze-button button {
        border: 0;
        background: #00F5D4;
        color: #0B0F19;
        box-shadow: 0 10px 24px rgba(0, 0, 0, 0.24);
    }

    .analyze-button button:hover {
        background: #55FFE9;
        color: #0B0F19;
        border: 0;
    }

    .result-card {
        margin-top: 18px;
        border: 1px solid var(--line);
        border-radius: 18px;
        padding: 22px;
        background: rgba(19, 27, 46, 0.86);
        backdrop-filter: blur(16px);
    }

    .result-card.high {
        border-left: 5px solid #FF5364;
        background: linear-gradient(135deg, rgba(19, 27, 46, 0.92) 60%, rgba(72, 26, 43, 0.82));
    }

    .result-card.medium {
        border-left: 5px solid #FFC857;
        background: linear-gradient(135deg, rgba(19, 27, 46, 0.92) 60%, rgba(72, 56, 22, 0.78));
    }

    .result-card.low {
        border-left: 5px solid #39D98A;
        background: linear-gradient(135deg, rgba(19, 27, 46, 0.92) 60%, rgba(19, 63, 54, 0.72));
    }

    .result-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
    }

    .risk-title {
        color: var(--navy);
        font-size: 13px;
        font-weight: 700;
        margin: 0 0 4px;
    }

    .risk-score {
        color: var(--navy);
        font-family: "Manrope", sans-serif;
        font-size: 34px;
        line-height: 1;
        font-weight: 800;
    }

    .risk-badge {
        display: inline-flex;
        border-radius: 999px;
        padding: 7px 11px;
        font-size: 12px;
        font-weight: 800;
        letter-spacing: 0.02em;
    }

    .risk-badge.high { background: #512431; color: #FF9AA7; }
    .risk-badge.medium { background: #4C3A1B; color: #FFD166; }
    .risk-badge.low { background: #154333; color: #79F2B1; }

    .indicator {
        border-top: 1px solid rgba(148, 163, 184, 0.18);
        margin-top: 16px;
        padding-top: 14px;
    }

    .indicator-title {
        color: var(--navy);
        font-size: 13px;
        font-weight: 800;
        margin-bottom: 8px;
    }

    .indicator-list {
        display: flex;
        flex-wrap: wrap;
        gap: 7px;
    }

    .indicator-chip {
        border-radius: 999px;
        background: #1A2B43;
        color: #C8D7E4;
        font-size: 12px;
        padding: 6px 9px;
    }

    [data-testid="stProgress"] div > div > div {
        background-color: #00F5D4;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        overflow: hidden;
    }

    .disclaimer {
        color: #94A3B8;
        font-size: 11px;
        line-height: 1.5;
        margin-top: 12px;
    }

    .privacy-note {
        color: #94A3B8;
        font-size: 12px;
        line-height: 1.5;
        margin: 2px 0 14px;
    }

    .footer {
        margin-top: 36px;
        padding-top: 20px;
        border-top: 1px solid var(--line);
        display: flex;
        justify-content: space-between;
        color: #94A3B8;
        font-size: 12px;
    }

    [data-testid="stDataFrame"] * {
        color: var(--ink);
    }

    @media (max-width: 760px) {
        .block-container {
            padding-left: 1rem;
            padding-right: 1rem;
        }
        .hero {
            grid-template-columns: 1fr;
        }
        .trust-card {
            margin-top: 4px;
        }
        .hero h1 {
            font-size: 42px;
        }
        .topbar {
            margin-bottom: 1.4rem;
        }
        .status-pill {
            display: none;
        }
        .footer {
            flex-direction: column;
            gap: 6px;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)


brand_col, clock_col = st.columns([3, 1])
with brand_col:
    st.markdown(
        """
        <div class="brand">
          <div class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="25" height="25" fill="none" xmlns="http://www.w3.org/2000/svg">
              <path d="M12 2.8 20 6v5.1c0 5.2-3.4 8.6-8 10.1-4.6-1.5-8-4.9-8-10.1V6l8-3.2Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
              <path d="m8.3 12.1 2.3 2.3 5.2-5.2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <span>ScamSathi AI</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
with clock_col:
    render_ist_status()

st.markdown(
    """
    <section class="hero">
      <div>
        <div class="eyebrow">Digital safety companion</div>
        <h1>Know before<br>you trust.</h1>
        <p class="hero-copy">
          Check any message for scam signals and review link reputation in seconds.
          Message text is analyzed here; when configured, links are checked with VirusTotal only when you analyze.
        </p>
      </div>
      <div class="trust-card">
        <div class="trust-item"><span class="trust-value">AI</span><span class="trust-label">Text analysis</span></div>
        <div class="trust-item"><span class="trust-value">Live</span><span class="trust-label">Link reputation</span></div>
        <div class="trust-item"><span class="trust-value">Clear</span><span class="trust-label">Threat signals</span></div>
      </div>
    </section>
    """,
    unsafe_allow_html=True,
)


scanner_tab, qr_tab, voice_tab, emergency_tab = st.tabs(
    [
        "🔍 Message & AI Scanner",
        "📱 UPI QR Safe-Sandbox",
        "🎙️ Voice Note Detector",
        "🚨 I Already Clicked (Emergency)",
    ]
)

with scanner_tab:
    st.markdown('<div class="scanner-card">', unsafe_allow_html=True)
    st.markdown(
        """
        <div class="section-heading">
          <div>
            <h2>Message scanner</h2>
            <p>Paste the message you received. No sample messages are pre-filled.</p>
          </div>
          <div class="step">01</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


    message = st.text_area(
        "SMS message",
        key="draft_message",
        placeholder="Paste any message or link you received...",
        height=178,
    )
    st.markdown(
        '<div class="privacy-note">When Gemini is configured, clicking Analyze sends this message to Google for analysis. Only extracted links are sent to VirusTotal. Don’t submit private messages or confidential/one-time links.</div>',
        unsafe_allow_html=True,
    )

    analyze_col, clear_col = st.columns([4, 1])
    with analyze_col:
        st.markdown('<div class="analyze-button">', unsafe_allow_html=True)
        analyze = st.button("Analyze message", type="primary", width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)
    with clear_col:
        st.button("Clear", width="stretch", on_click=clear_draft_message)


    WARNING_SIGNS = [
        "urgent", "verify your account", "click here", "claim your prize",
        "won a lottery", "bank details", "password", "otp", "free gift",
        "limited time", "send money", "account blocked", "gift card",
        "confirm now", "suspended", "cash reward",
    ]

    MAX_LINKS_PER_MESSAGE = 5


    def extract_indicators(text, links):
        lowered = text.lower()
        indicators = [sign for sign in WARNING_SIGNS if sign in lowered]
        if links:
            indicators.append(f"{len(links)} link{'s' if len(links) != 1 else ''} detected")

        if re.search(r"\b\d{6}\b", text):
            indicators.append("6-digit code mentioned")

        return indicators


    if analyze:

        if analyze:
    # (Keep your existing line that reads the text box, e.g., message = ...)
    cpp_res = run_cpp_prefilter(message)
    if cpp_res["cpp_score"] > 0 or cpp_res["entropy"] > 0:
        c1, c2, c3 = st.columns(3)
        c1.metric("⚡ C++ Pre-Filter Score", f"{cpp_res['cpp_score']}/100")
        c2.metric("URL Shannon Entropy", f"{cpp_res['entropy']:.2f}")
        c3.metric("Target Brand", cpp_res["brand"].upper())
        
        cleaned = message.strip()
        if not cleaned:
            st.warning("Paste an SMS message before analyzing.")
        else:
            links = extract_links(cleaned)
            link_results = []
            api_key = get_virustotal_api_key()
            if links and api_key:
                with st.spinner("Checking links with VirusTotal..."):
                    for link in links[:MAX_LINKS_PER_MESSAGE]:
                        try:
                            link_results.append(check_link_with_virustotal(link, api_key))
                        except RuntimeError as error:
                            link_results.append({
                                "url": link,
                                "status": "error",
                                "detail": str(error),
                            })

            local_result = build_local_analysis(cleaned)
            gemini_key = get_secret("GEMINI_API_KEY")
            analysis_source = "Local heuristic fallback"
            gemini_error = None
            analysis = local_result
            if gemini_key:
                try:
                    analysis = analyze_message_with_gemini(
                        build_genai_client(gemini_key),
                        cleaned,
                    )
                    analysis_source = f"Gemini ({analysis['model_name']}) + local rules"
                except Exception as error:
                    gemini_error = str(error)[:240]

            prediction = str(model.predict([cleaned])[0]).lower()
            indicators = extract_indicators(cleaned, links)
            model_score = 70 if prediction == "spam" else 10
            if hasattr(model, "predict_proba"):
                classes = list(model.classes_)
                if "spam" in classes:
                    spam_index = classes.index("spam")
                    spam_probability = float(model.predict_proba([cleaned])[0][spam_index])
                    model_score = max(model_score, round(spam_probability * 100))

            risk_score = max(
                int(analysis["risk_score"]),
                int(local_result["risk_score"]),
                model_score,
            )
            if any(result["status"] == "malicious" for result in link_results):
                risk_score = max(risk_score, 95)
            elif any(result["status"] == "suspicious" for result in link_results):
                risk_score = max(risk_score, 75)
            if links and (
                not api_key
                or any(
                    result["status"] in ("pending", "not_checked", "error")
                    for result in link_results
                )
            ):
                risk_score = max(risk_score, 40)
            st.session_state.latest_risk_flagged = risk_score >= 40
            st.session_state.generated_safe_replies = False

            if risk_score >= 70:
                risk_level = "high"
                risk_label = "Critical risk"
            elif risk_score >= 40:
                risk_level = "medium"
                risk_label = "Caution"
            else:
                risk_level = "low"
                risk_label = "No strong signals"

            triggers = list(dict.fromkeys(
                analysis.get("psychological_triggers", [])
                + local_result.get("psychological_triggers", [])
            ))
            result_classification = (
                "Potential scam"
                if prediction == "spam"
                or any(result["status"] in ("malicious", "suspicious") for result in link_results)
                else analysis["scam_category"]
            )
            timestamp = format_ist()
            result_note = analysis["plain_explanation"]
            st.session_state.analysis_result = {
                "risk_score": risk_score,
                "risk_level": risk_level,
                "risk_label": risk_label,
                "classification": result_classification,
                "explanation": result_note,
                "triggers": triggers,
                "replies": analysis["decoy_replies"],
                "indicators": indicators,
                "links": links,
                "link_results": link_results,
                "analysis_source": analysis_source,
                "gemini_error": gemini_error,
                "timestamp": timestamp,
            }
            st.session_state.history.insert(
                0,
                {
                    "Time (IST)": timestamp,
                    "Result": risk_label,
                    "Score": risk_score,
                    "Classification": result_classification,
                },
            )
            st.session_state.history = st.session_state.history[:20]

    result = st.session_state.analysis_result
    if result:
        risk_score = result["risk_score"]
        risk_level = result["risk_level"]
        risk_label = result["risk_label"]
        result_note = html.escape(result["explanation"])
        indicators_html = "".join(
            f'<span class="indicator-chip">{html.escape(item)}</span>'
            for item in result["indicators"][:8]
        )
        triggers_html = "".join(
            f'<span class="indicator-chip">{html.escape(item)}</span>'
            for item in result["triggers"]
        )
        st.markdown(
            f"""
            <div class="result-card {risk_level}">
              <div class="result-top">
                <div>
                  <p class="risk-title">Indicative risk score</p>
                  <div class="risk-score">{risk_score}/100</div>
                </div>
                <span class="risk-badge {risk_level}">{risk_label}</span>
              </div>
              <div class="indicator">
                <div class="indicator-title">{html.escape(result["classification"])}</div>
                <div>{result_note}</div>
                <div class="indicator-list">{triggers_html or indicators_html}</div>
              </div>
            </div>
            <div class="disclaimer">
              Analysis method: {html.escape(result["analysis_source"])}.
              A risk score is a warning aid, not proof of fraud or safety.
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.progress(risk_score / 100)
        if result["gemini_error"]:
            st.warning(
                "Gemini analysis failed; local rules and the SMS model were used instead. "
                f"Details: {result['gemini_error']}"
            )
        elif not get_secret("GEMINI_API_KEY"):
            st.info(
                "Gemini is not configured. This result uses local heuristics and the "
                "existing SMS model; add GEMINI_API_KEY to enable multilingual AI analysis."
            )

        if result["links"] and not get_virustotal_api_key():
            st.warning(
                "Link reputation was not checked because VirusTotal is not configured. "
                "Set VIRUSTOTAL_API_KEY in Streamlit secrets to enable it."
            )
        elif result["link_results"]:
            st.subheader("Link reputation")
            for link_result in result["link_results"]:
                status_labels = {
                    "malicious": "🚨 Malicious detections",
                    "suspicious": "⚠️ Suspicious detections",
                    "no_detections": "No detections reported",
                    "pending": "Scan pending / unknown",
                    "not_checked": "Not submitted",
                    "error": "Check failed",
                }
                st.markdown(f"**{status_labels[link_result['status']]}**")
                st.code(link_result["url"], language=None, wrap_lines=True)
                if link_result["status"] == "error":
                    st.error(link_result["detail"])
                else:
                    st.caption(link_result["detail"])
            if len(result["links"]) > MAX_LINKS_PER_MESSAGE:
                st.caption(
                    f"Only the first {MAX_LINKS_PER_MESSAGE} of {len(result['links'])} links were checked."
                )

        if result["risk_score"] >= 40:
            st.warning("The safest response is not to engage. If you choose, use a harmless decoy reply:")
            if st.button("Show 3 harmless decoy replies", key="show_decoy_replies"):
                st.session_state.generated_safe_replies = True
            if st.session_state.generated_safe_replies:
                for index, reply in enumerate(result["replies"], start=1):
                    st.markdown(f"{index}. {html.escape(reply)}")


    st.markdown("</div>", unsafe_allow_html=True)

    st.write("")
    st.markdown('<div class="history-card">', unsafe_allow_html=True)
    st.markdown(
        """
        <div class="section-heading">
          <div>
            <h2>Recent checks</h2>
            <p>Available only in this browser session.</p>
          </div>
          <div class="step">02</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.session_state.history:
        history_df = pd.DataFrame(st.session_state.history)
        st.dataframe(history_df, width="stretch", hide_index=True)
        if st.button("Clear history", width="content"):
            st.session_state.history = []
            st.rerun()
    else:
        st.caption("No messages analyzed yet.")

    st.markdown("</div>", unsafe_allow_html=True)
    render_tactic_panel()


with qr_tab:
    st.subheader("UPI QR safe sandbox")
    st.error(
        "**UPI safety:** A payment QR is a request to pay, not receive money. "
        "Decoding it alone does not deduct funds, but approving the payment in your "
        "UPI app (usually with your PIN) authorizes money to leave your account."
    )
    st.write(
        "Upload a screenshot to decode it locally. This tool does not open the link, "
        "launch a UPI app, or make a payment."
    )
    qr_image = st.file_uploader(
        "Upload a QR-code image",
        type=["png", "jpg", "jpeg", "webp"],
        key="upi_qr_image",
        help="Images are decoded on this app; maximum file size is 5 MB.",
    )
    if qr_image is not None:
        if qr_image.size > 5 * 1024 * 1024:
            st.error("Image is larger than 5 MB. Upload a smaller screenshot.")
        else:
            try:
                qr_result = decode_upi_qr_image(qr_image.getvalue())
            except (RuntimeError, ValueError) as error:
                st.error(str(error))
            else:
                if qr_result["type"] == "upi":
                    st.error("UPI payment request detected — do not pay unless you independently trust the recipient.")
                    st.write("**Payee VPA (as encoded):**", qr_result["vpa"] or "Not specified")
                    st.write("**Payee name (unverified):**", qr_result["payee"] or "Not specified")
                    amount = qr_result["amount"]
                    if amount:
                        st.write(f"**Requested amount:** {qr_result['currency']} {amount}")
                    else:
                        st.write("**Requested amount:** Not specified")
                    if qr_result["note"]:
                        st.write("**Payment note (unverified):**", qr_result["note"])
                    st.code(qr_result["payload"], language=None, wrap_lines=True)
                    st.caption(
                        "QR details are unverified and can be forged. Check the recipient "
                        "and amount in your UPI app before approving. Never share your PIN."
                    )
                else:
                    st.info("QR decoded, but it is not a UPI payment link.")
                    st.code(qr_result["payload"], language=None, wrap_lines=True)
                    st.caption("The decoded content is shown as text only and has not been opened.")


with voice_tab:
    st.subheader("Voice note & audio scam detector")
    st.write(
        "Upload a voice note to transcribe Hindi, Punjabi, English, or mixed speech "
        "and check for impersonation, OTP/KYC requests, payment pressure, or remote-access scams."
    )
    audio_file = st.file_uploader(
        "Choose an audio file",
        type=["mp3", "wav", "ogg", "m4a"],
        key="voice_note_upload",
        help="Maximum audio size is 15 MB.",
    )
    if audio_file is not None:
        st.warning(
            "Audio is sent to Google Gemini only when you click Analyze voice note. "
            "Do not upload private recordings without permission."
        )
        audio_mime_types = {
            "mp3": "audio/mpeg",
            "wav": "audio/wav",
            "ogg": "audio/ogg",
            "m4a": "audio/mp4",
        }
        audio_suffix = audio_file.name.rsplit(".", 1)[-1].lower()
        if audio_file.size > MAX_AUDIO_BYTES:
            st.error("Audio file is larger than 15 MB. Choose a smaller recording.")
        elif st.button("Analyze voice note", type="primary", key="analyze_voice_note"):
            gemini_key = get_secret("GEMINI_API_KEY")
            if not gemini_key:
                st.error(
                    "Voice transcription needs GEMINI_API_KEY. Message scanning still "
                    "works with local rules when Gemini is not configured."
                )
            else:
                try:
                    with st.spinner("Transcribing and checking the voice note..."):
                        st.session_state.audio_result = transcribe_and_analyze_audio(
                            build_genai_client(gemini_key),
                            audio_file.getvalue(),
                            audio_mime_types[audio_suffix],
                        )
                except Exception as error:
                    st.session_state.audio_result = None
                    st.error(f"Gemini could not analyze this audio: {str(error)[:300]}")

    if st.session_state.audio_result:
        audio_result = st.session_state.audio_result
        st.session_state.transcribed_voice_note = audio_result["transcript"]
        audio_alert = {
            "Low": st.success,
            "Medium": st.warning,
            "High": st.error,
        }[audio_result["risk_level"]]
        audio_alert(f"Voice-note risk: {audio_result['risk_level']}")
        st.markdown("#### Transcript")
        st.text_area(
            "Transcribed audio",
            height=180,
            disabled=True,
            key="transcribed_voice_note",
        )
        st.markdown("#### Signals and safety guidance")
        st.write(audio_result["explanation"])
        for signal in audio_result["signals"]:
            st.markdown(f"- {html.escape(signal)}")
        for step in audio_result["safety_steps"]:
            st.markdown(f"- {html.escape(step)}")
        st.caption("AI transcription can be inaccurate. Verify important claims independently.")


with emergency_tab:
    st.subheader("Post-click triage & recovery")
    st.error(
        "If money was debited, contact your bank and call India’s cyber-fraud helpline "
        "**1930 immediately**. Report at cybercrime.gov.in as soon as possible."
    )
    scenario = st.selectbox(
        "What happened?",
        [
            "Clicked a link only",
            "Installed an APK or screen-sharing app",
            "Entered password/OTP/card details",
            "Money already debited",
        ],
        key="triage_scenario",
    )
    st.markdown("#### Containment checklist")
    steps = triage_steps(scenario)
    completed = 0
    for index, step in enumerate(steps):
        if st.checkbox(step, key=f"triage_{scenario}_{index}"):
            completed += 1
    st.progress(completed / len(steps))
    st.caption(f"{completed} of {len(steps)} steps marked complete.")

    st.markdown("#### Draft an incident summary")
    st.caption(
        "Do not enter passwords, OTPs, UPI PINs, CVV, or full card/account numbers. "
        "Only share a transaction reference if you have it."
    )
    incident_date_time = st.text_input(
        "Approximate date and time",
        key="incident_date_time",
        placeholder="For example: 16 Dec 2026, around 2:30 PM IST",
    )
    incident_provider = st.text_input(
        "Bank or payment app (optional)",
        key="incident_provider",
    )
    incident_amount = st.text_input(
        "Amount (optional)",
        key="incident_amount",
    )
    incident_utr = st.text_input(
        "12-digit UTR / transaction reference (optional)",
        key="incident_utr",
        max_chars=32,
    )
    incident_description = st.text_area(
        "What happened? (avoid secrets and full account details)",
        key="incident_description",
        height=120,
    )
    use_gemini_for_complaint = st.checkbox(
        "I agree to send these incident details to Google Gemini to draft the summary.",
        key="share_complaint_with_gemini",
        value=False,
    )
    if st.button("Generate complaint summary", key="generate_complaint_summary"):
        if incident_utr and not re.fullmatch(r"\d{12}", incident_utr.strip()):
            st.error("The UTR/reference should be 12 digits, or leave it blank if unavailable.")
        else:
            incident_details = {
                "scenario": scenario,
                "date_time": incident_date_time,
                "provider": incident_provider,
                "amount": incident_amount,
                "utr": incident_utr,
                "description": incident_description,
            }
            summary = build_local_complaint_summary(incident_details)
            if use_gemini_for_complaint:
                gemini_key = get_secret("GEMINI_API_KEY")
                if not gemini_key:
                    st.warning("Gemini is not configured; generated a local template instead.")
                else:
                    try:
                        summary = generate_complaint_summary_with_gemini(
                            build_genai_client(gemini_key),
                            summary,
                        )
                    except Exception as error:
                        st.warning(
                            "Gemini summary generation failed; using a local template. "
                            f"Details: {str(error)[:240]}"
                        )
            st.session_state.complaint_summary = summary
            st.session_state.complaint_summary_output = summary

    if st.session_state.complaint_summary:
        st.text_area(
            "Complaint summary draft",
            height=220,
            disabled=True,
            key="complaint_summary_output",
        )
        st.caption(
            "Review and correct this draft before submitting it at "
            "cybercrime.gov.in. Do not treat it as legal advice."
        )


st.markdown(
    """
    <div class="footer">
      <span>ScamSathi AI · Built for a safer digital India</span>
      <span>AI assistance, human judgment</span>
    </div>
    """,
    unsafe_allow_html=True,
)
