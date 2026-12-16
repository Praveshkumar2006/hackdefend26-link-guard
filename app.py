import datetime
import html
import os
import re

import joblib
import pandas as pd
import streamlit as st

from link_checker import check_link_with_virustotal, extract_links
from active_defense import SAFE_REPLIES, analyze_tactics, decode_upi_qr_image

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


def clear_draft_message():
    st.session_state.draft_message = ""
    st.session_state.latest_risk_flagged = False
    st.session_state.generated_safe_replies = False


st.markdown(
    """
    <style>
    :root {
        --ink: #e8f0f3;
        --muted: #9bacb7;
        --navy: #e8f0f3;
        --teal: #62d2c2;
        --cream: #0c151b;
        --line: #293a44;
        --white: #13212a;
    }

    .stApp {
        background:
            radial-gradient(circle at 92% 4%, rgba(35, 155, 143, 0.15), transparent 22rem),
            linear-gradient(180deg, #0b141a 0%, #101c23 100%);
        color: var(--ink);
        font-family: "DM Sans", sans-serif;
    }

    [data-testid="stHeader"] {
        background: rgba(11, 20, 26, 0.92);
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
        background: #62d2c2;
        color: #0d1a20;
        box-shadow: 0 8px 20px rgba(0, 0, 0, 0.28);
    }

    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        border: 1px solid #30464f;
        background: rgba(19, 33, 42, 0.88);
        border-radius: 999px;
        padding: 8px 13px;
        color: #a7c0c2;
        font-size: 13px;
        font-weight: 600;
    }

    .status-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #35a77a;
        box-shadow: 0 0 0 4px rgba(53, 167, 122, 0.11);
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
        background: rgba(19, 33, 42, 0.88);
        border: 1px solid var(--line);
        border-radius: 20px;
        padding: 22px;
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        box-shadow: 0 16px 40px rgba(0, 0, 0, 0.2);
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
        border: 1px solid var(--line);
        background: rgba(19, 33, 42, 0.96);
        border-radius: 22px;
        box-shadow: 0 18px 50px rgba(0, 0, 0, 0.22);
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
        background: #1b3439;
        color: var(--teal);
        font-size: 12px;
        font-weight: 800;
    }

    div[data-testid="stTextArea"] textarea {
        border: 1.5px solid #344a54;
        border-radius: 14px;
        background: #0d181e;
        color: var(--ink);
        min-height: 178px;
        font-size: 15px;
        padding: 14px 15px;
        transition: border-color 0.18s, box-shadow 0.18s;
    }

    div[data-testid="stTextArea"] textarea:focus {
        border-color: #62d2c2;
        box-shadow: 0 0 0 3px rgba(98, 210, 194, 0.14);
    }

    div[data-testid="stTextArea"] label {
        color: var(--ink);
        font-weight: 700;
    }

    div[data-testid="stButton"] button {
        min-height: 46px;
        border-radius: 12px;
        border: 1px solid #344a54;
        background: #1a2a33;
        color: var(--ink);
        font-weight: 700;
        box-shadow: none;
    }

    div[data-testid="stButton"] button:hover {
        border-color: #62d2c2;
        background: #203841;
        color: var(--ink);
    }

    .analyze-button button {
        border: 0;
        background: #62d2c2;
        color: #0d1a20;
        box-shadow: 0 10px 24px rgba(0, 0, 0, 0.24);
    }

    .analyze-button button:hover {
        background: #80e0d1;
        color: #0d1a20;
        border: 0;
    }

    .result-card {
        margin-top: 18px;
        border: 1px solid var(--line);
        border-radius: 18px;
        padding: 22px;
        background: #15252d;
    }

    .result-card.high {
        border-left: 5px solid #c84f54;
        background: linear-gradient(135deg, #15252d 60%, #2a1c22);
    }

    .result-card.medium {
        border-left: 5px solid #d79532;
        background: linear-gradient(135deg, #15252d 60%, #2a2519);
    }

    .result-card.low {
        border-left: 5px solid #319576;
        background: linear-gradient(135deg, #15252d 60%, #172b29);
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

    .risk-badge.high { background: #4a252b; color: #ff9a9f; }
    .risk-badge.medium { background: #46371e; color: #f2c36f; }
    .risk-badge.low { background: #1d4037; color: #83d9b3; }

    .indicator {
        border-top: 1px solid #2a3c44;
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
        background: #20343b;
        color: #c1d4d4;
        font-size: 12px;
        padding: 6px 9px;
    }

    [data-testid="stProgress"] div > div > div {
        background-color: #62d2c2;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #2a3c44;
        border-radius: 12px;
        overflow: hidden;
    }

    .disclaimer {
        color: #91a5aa;
        font-size: 11px;
        line-height: 1.5;
        margin-top: 12px;
    }

    .privacy-note {
        color: #91a5aa;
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
        color: #91a5aa;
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


st.markdown(
    """
    <div class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="25" height="25" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M12 2.8 20 6v5.1c0 5.2-3.4 8.6-8 10.1-4.6-1.5-8-4.9-8-10.1V6l8-3.2Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
            <path d="m8.3 12.1 2.3 2.3 5.2-5.2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <span>ScamSathi AI</span>
      </div>
      <div class="status-pill"><span class="status-dot"></span> Text local · link reputation lookup</div>
    </div>
    """,
    unsafe_allow_html=True,
)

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


scanner_tab, tactics_tab, qr_tab = st.tabs(["Message & link scanner", "Scam tactics & help", "UPI QR safety"])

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
        '<div class="privacy-note">Your message is analyzed here. If it contains a link, only the link is sent to VirusTotal when you click Analyze. Don’t submit private or one-time links.</div>',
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


    def get_virustotal_api_key():
        api_key = os.environ.get("VT_API_KEY", "").strip()
        if api_key:
            return api_key

        try:
            return str(st.secrets.get("VT_API_KEY", "")).strip() or None
        except (FileNotFoundError, KeyError):
            return None


    def extract_indicators(text, links):
        lowered = text.lower()
        indicators = [sign for sign in WARNING_SIGNS if sign in lowered]
        if links:
            indicators.append(f"{len(links)} link{'s' if len(links) != 1 else ''} detected")

        if re.search(r"\b\d{6}\b", text):
            indicators.append("6-digit code mentioned")

        return indicators


    if analyze:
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

            prediction = str(model.predict([cleaned])[0]).lower()
            indicators = extract_indicators(cleaned, links)

            spam_probability = 0.0
            if hasattr(model, "predict_proba"):
                try:
                    classes = list(model.classes_)
                    spam_index = classes.index("spam")
                    spam_probability = float(model.predict_proba([cleaned])[0][spam_index])
                except (AttributeError, ValueError, IndexError):
                    spam_probability = 0.0

            if prediction == "spam" and spam_probability == 0:
                base_score = 70
            else:
                base_score = spam_probability * 100

            risk_score = round(min(base_score + min(len(indicators) * 4, 20), 100))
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
            link_flagged = any(
                result["status"] in ("malicious", "suspicious")
                for result in link_results
            )
            text_classification = (
                "Text pattern: potential spam"
                if prediction == "spam"
                else "Text pattern: no strong spam signal"
            )
            result_classification = (
                "Potential scam" if link_flagged else text_classification
            )

            if risk_score >= 70:
                risk_level = "high"
                risk_label = "High risk"
                result_note = "This message shows several scam indicators."
            elif risk_score >= 40:
                risk_level = "medium"
                risk_label = "Medium risk"
                result_note = "Use caution and verify the request independently."
            else:
                risk_level = "low"
                risk_label = "Low risk"
                result_note = "No strong scam pattern was found, but remain cautious."

            timestamp = datetime.datetime.now().strftime("%H:%M")
            st.session_state.history.insert(
                0,
                {
                    "Time": timestamp,
                    "Result": risk_label,
                    "Score": risk_score,
                    "Classification": result_classification,
                },
            )
            st.session_state.history = st.session_state.history[:20]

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
                    <div class="indicator-title">
                      {result_classification} · {result_note}
                    </div>
                    {(
                        '<div class="indicator-list">' +
                        "".join(f'<span class="indicator-chip">{indicator}</span>' for indicator in indicators[:8]) +
                        "</div>"
                        if indicators
                        else '<div class="indicator-title" style="font-weight:500;color:#718079;">No specific warning indicators detected.</div>'
                    )}
                  </div>
                </div>
                <div class="disclaimer">
                  This score is an indicative estimate, not calibrated fraud probability or a definitive verdict.
                  Never share an OTP, password, PIN, or banking details.
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.progress(risk_score / 100)

            if links and not api_key:
                st.warning(
                    "A link was found, but its reputation was not checked because VirusTotal is not configured. "
                    "Set the VT_API_KEY environment variable to enable link checks."
                )
            elif link_results:
                st.subheader("Link reputation")
                for result in link_results:
                    status_labels = {
                        "malicious": "🚨 Malicious detections",
                        "suspicious": "⚠️ Suspicious detections",
                        "no_detections": "No detections reported",
                        "pending": "Scan pending / unknown",
                        "not_checked": "Not submitted",
                        "error": "Check failed",
                    }
                    st.markdown(f"**{status_labels[result['status']]}**")
                    st.code(result["url"], language=None, wrap_lines=True)
                    if result["status"] == "error":
                        st.error(result["detail"])
                    else:
                        st.caption(result["detail"])
                if len(links) > MAX_LINKS_PER_MESSAGE:
                    st.caption(
                        f"Only the first {MAX_LINKS_PER_MESSAGE} of {len(links)} links were checked."
                    )

            if risk_level in ("high", "medium"):
                st.info("Do not click suspicious links or reply. Verify the sender through an official app or phone number you already trust.")
            else:
                st.success("If the message is unexpected, verify it independently before taking action.")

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




with tactics_tab:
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
            "Urgency": "#f0b858",
            "False authority": "#bb91ff",
            "Greed / reward": "#61d8b0",
            "Fear / threat": "#ff898f",
        }
        st.markdown("#### Manipulation signals found")
        for finding in st.session_state.tactic_findings:
            color = badge_colors.get(finding["tactic"], "#b9c9cf")
            label = html.escape(finding["tactic"])
            matches = ", ".join(html.escape(match) for match in finding["matches"])
            explanation = html.escape(finding["explanation"])
            st.markdown(
                f"""
                <div style="border:1px solid #30464f;border-radius:12px;padding:14px;margin:10px 0;background:#13212a">
                  <span style="display:inline-block;background:{color};color:#102027;border-radius:999px;padding:5px 10px;font-weight:700;font-size:12px">{label}</span>
                  <div style="margin-top:9px;color:#dce8eb"><b>Matched:</b> {matches}</div>
                  <div style="margin-top:5px;color:#aabdc4">{explanation}</div>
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
            for index, reply in enumerate(SAFE_REPLIES, start=1):
                st.markdown(f"{index}. {reply}")


with qr_tab:
    st.subheader("UPI QR safe sandbox")
    st.warning(
        "A UPI payment QR normally requests money from you. Scanning it does not "
        "receive money; never enter your UPI PIN to receive funds."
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

st.markdown(
    """
    <div class="footer">
      <span>ScamSathi AI · Built for a safer digital India</span>
      <span>AI assistance, human judgment</span>
    </div>
    """,
    unsafe_allow_html=True,
)
