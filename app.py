
import streamlit as st
import joblib

# Load the improved AI model
model = joblib.load("model/spam_model_v2.joblib")

# Page configuration
st.set_page_config(
    page_title="ScamSathi AI",
    page_icon="🛡️",
    layout="centered"
)

# Custom design
st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #0f172a, #172554);
    color: white;
}

.main-title {
    text-align: center;
    font-size: 45px;
    font-weight: bold;
    color: #38bdf8;
}

.subtitle {
    text-align: center;
    color: #cbd5e1;
    font-size: 18px;
}

.info-card {
    background: #1e293b;
    padding: 22px;
    border-radius: 15px;
    border: 1px solid #334155;
    text-align: center;
}

.stTextArea textarea {
    background-color: #f8fafc;
    color: #0f172a;
    border-radius: 10px;
}

.stButton button {
    background-color: #0284c7;
    color: white;
    border-radius: 10px;
    width: 100%;
    font-weight: bold;
    padding: 12px;
}
</style>
""", unsafe_allow_html=True)

# Website heading
st.markdown(
    '<div class="main-title">🛡️ ScamSathi AI</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">Your Digital Safety Partner</div>',
    unsafe_allow_html=True
)

st.write("")

st.markdown("""
<div class="info-card">
<h3>Stay Safe From Digital Scams</h3>
<p>Analyze suspicious SMS messages using Artificial Intelligence
and identify potentially dangerous messages.</p>
</div>
""", unsafe_allow_html=True)

st.write("")

# Scanner section
st.subheader("🔍 SMS Security Scanner")

message = st.text_area(
    "Enter your SMS message:",
    placeholder="Paste a suspicious SMS message here...",
    height=150
)

if st.button("🛡️ Analyze Message"):

    if message.strip():

        prediction = model.predict([message])[0]

        st.divider()
        st.subheader("📊 Security Analysis")

        if str(prediction).lower() == "spam":

            st.error("🚨 HIGH RISK: Potential Spam Message")

            st.write(
                "This message has been classified as spam. "
                "Avoid clicking suspicious links or sharing "
                "personal and banking information."
            )

        else:

            st.success("✅ Message Classified as Normal")

            st.write(
                "The AI classified this message as normal. "
                "However, always verify unexpected requests "
                "independently."
            )

        st.caption(
            "AI predictions are not guarantees. "
            "Always verify suspicious messages independently."
        )

    else:
        st.warning("Please enter a message first.")

# Footer
st.divider()

st.markdown(
    "<center>🛡️ ScamSathi AI | Built for a Safer Digital India</center>",
    unsafe_allow_html=True
)
