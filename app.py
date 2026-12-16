import datetime
import re

import joblib
import pandas as pd
import streamlit as st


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


st.markdown(
    """
    <style>
    :root {
        --ink: #172a3a;
        --muted: #66768a;
        --navy: #12354a;
        --teal: #087d78;
        --cream: #f4f7f6;
        --line: #dde7e5;
        --white: #ffffff;
    }

    .stApp {
        background:
            radial-gradient(circle at 92% 4%, rgba(45, 167, 157, 0.12), transparent 22rem),
            linear-gradient(180deg, #fbfdfc 0%, #f3f7f6 100%);
        color: var(--ink);
        font-family: "DM Sans", sans-serif;
    }

    [data-testid="stHeader"] {
        background: transparent;
    }

    [data-testid="stToolbar"], #MainMenu, footer {
        visibility: hidden;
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
        background: var(--navy);
        color: white;
        box-shadow: 0 8px 20px rgba(18, 53, 74, 0.16);
    }

    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        border: 1px solid #d5e7e3;
        background: rgba(255, 255, 255, 0.82);
        border-radius: 999px;
        padding: 8px 13px;
        color: #557066;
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
        background: rgba(255, 255, 255, 0.78);
        border: 1px solid var(--line);
        border-radius: 20px;
        padding: 22px;
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        box-shadow: 0 16px 40px rgba(28, 65, 72, 0.07);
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
        background: rgba(255, 255, 255, 0.94);
        border-radius: 22px;
        box-shadow: 0 18px 50px rgba(28, 65, 72, 0.07);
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
        background: #edf5f3;
        color: var(--teal);
        font-size: 12px;
        font-weight: 800;
    }

    .sample-label {
        color: #708096;
        font-size: 12px;
        font-weight: 700;
        margin: 12px 0 7px;
    }

    div[data-testid="stTextArea"] textarea {
        border: 1.5px solid #cfddd9;
        border-radius: 14px;
        background: #fbfdfc;
        color: var(--ink);
        min-height: 178px;
        font-size: 15px;
        padding: 14px 15px;
        transition: border-color 0.18s, box-shadow 0.18s;
    }

    div[data-testid="stTextArea"] textarea:focus {
        border-color: #4b9e98;
        box-shadow: 0 0 0 3px rgba(75, 158, 152, 0.12);
    }

    div[data-testid="stTextArea"] label {
        color: var(--ink);
        font-weight: 700;
    }

    div[data-testid="stButton"] button {
        min-height: 46px;
        border-radius: 12px;
        border: 1px solid #d7e3e0;
        background: #ffffff;
        color: var(--navy);
        font-weight: 700;
        box-shadow: none;
    }

    div[data-testid="stButton"] button:hover {
        border-color: #91b9b3;
        background: #f7fbfa;
        color: var(--navy);
    }

    .analyze-button button {
        border: 0;
        background: var(--navy);
        color: white;
        box-shadow: 0 10px 24px rgba(18, 53, 74, 0.16);
    }

    .analyze-button button:hover {
        background: #194860;
        color: white;
        border: 0;
    }

    .result-card {
        margin-top: 18px;
        border: 1px solid var(--line);
        border-radius: 18px;
        padding: 22px;
        background: #ffffff;
    }

    .result-card.high {
        border-left: 5px solid #c84f54;
        background: linear-gradient(135deg, #fff 60%, #fff5f5);
    }

    .result-card.medium {
        border-left: 5px solid #d79532;
        background: linear-gradient(135deg, #fff 60%, #fffaf0);
    }

    .result-card.low {
        border-left: 5px solid #319576;
        background: linear-gradient(135deg, #fff 60%, #f2faf7);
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

    .risk-badge.high { background: #fdebec; color: #a7383d; }
    .risk-badge.medium { background: #fff0d5; color: #946219; }
    .risk-badge.low { background: #e8f5ef; color: #26765c; }

    .indicator {
        border-top: 1px solid #edf1f0;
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
        background: #f0f4f3;
        color: #556a64;
        font-size: 12px;
        padding: 6px 9px;
    }

    [data-testid="stProgress"] div > div > div {
        background-color: #087d78;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #edf1f0;
        border-radius: 12px;
        overflow: hidden;
    }

    .disclaimer {
        color: #82908d;
        font-size: 11px;
        line-height: 1.5;
        margin-top: 12px;
    }

    .footer {
        margin-top: 36px;
        padding-top: 20px;
        border-top: 1px solid var(--line);
        display: flex;
        justify-content: space-between;
        color: #7d8b97;
        font-size: 12px;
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
        <div class="brand-mark">SH</div>
        <span>ScamSathi AI</span>
      </div>
      <div class="status-pill"><span class="status-dot"></span> Privacy-first analysis</div>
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
          Check a suspicious SMS for scam signals, risky language, and links in seconds.
          Your message stays in this session.
        </p>
      </div>
      <div class="trust-card">
        <div class="trust-item"><span class="trust-value">AI</span><span class="trust-label">Pattern analysis</span></div>
        <div class="trust-item"><span class="trust-value">Instant</span><span class="trust-label">Result</span></div>
        <div class="trust-item"><span class="trust-value">Private</span><span class="trust-label">Local session</span></div>
      </div>
    </section>
    """,
    unsafe_allow_html=True,
)


st.markdown('<div class="scanner-card">', unsafe_allow_html=True)
st.markdown(
    """
    <div class="section-heading">
      <div>
        <h2>Message scanner</h2>
        <p>Paste the full text exactly as received.</p>
      </div>
      <div class="step">01</div>
    </div>
    """,
    unsafe_allow_html=True,
)


def set_sample(text):
    st.session_state.draft_message = text


st.markdown('<div class="sample-label">Try an example</div>', unsafe_allow_html=True)
sample_col1, sample_col2, sample_col3 = st.columns(3)
with sample_col1:
    st.button("Prize message", on_click=set_sample, args=("Congratulations! You won a cash prize. Click here to claim it within 10 minutes.",))
with sample_col2:
    st.button("Account alert", on_click=set_sample, args=("URGENT: Your bank account will be blocked today. Verify your account and share the OTP.",))
with sample_col3:
    st.button("Normal message", on_click=set_sample, args=("Hi Mom, I will be home after work at around 6 PM.",))

message = st.text_area(
    "SMS message",
    key="draft_message",
    placeholder="Paste a suspicious message here...",
    height=178,
)

analyze_col, clear_col = st.columns([4, 1])
with analyze_col:
    st.markdown('<div class="analyze-button">', unsafe_allow_html=True)
    analyze = st.button("Analyze message", type="primary", use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)
with clear_col:
    clear = st.button("Clear", use_container_width=True)

if clear:
    st.session_state.draft_message = ""
    st.rerun()


WARNING_SIGNS = [
    "urgent", "verify your account", "click here", "claim your prize",
    "won a lottery", "bank details", "password", "otp", "free gift",
    "limited time", "send money", "account blocked", "gift card",
    "confirm now", "suspended", "cash reward",
]


def extract_indicators(text):
    lowered = text.lower()
    indicators = [sign for sign in WARNING_SIGNS if sign in lowered]

    links = re.findall(r"https?://[^\s]+|www\.[^\s]+", text, flags=re.IGNORECASE)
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
        prediction = str(model.predict([cleaned])[0]).lower()
        indicators = extract_indicators(cleaned)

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
                "Classification": "Potential spam" if prediction == "spam" else "Normal",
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
                  {"Potential spam" if prediction == "spam" else "Normal message"} · {result_note}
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

        if risk_level in ("high", "medium"):
            st.info("Do not click links or reply. Verify the sender through an official app or phone number you already trust.")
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
    st.dataframe(history_df, use_container_width=True, hide_index=True)
    if st.button("Clear history", use_container_width=False):
        st.session_state.history = []
        st.rerun()
else:
    st.caption("No messages analyzed yet.")

st.markdown("</div>", unsafe_allow_html=True)

st.markdown(
    """
    <div class="footer">
      <span>ScamSathi AI · Built for a safer digital India</span>
      <span>AI assistance, human judgment</span>
    </div>
    """,
    unsafe_allow_html=True,
)
