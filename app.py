
import streamlit as st
import joblib
import pandas as pd

# Page configuration
st.set_page_config(
    page_title="ScamSathi AI",
    page_icon="🛡️",
    layout="centered"
)

# Load AI model
model = joblib.load("model/spam_model_v2.joblib")

# Initialize message history
if "history" not in st.session_state:
    st.session_state.history = []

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

# SMS Scanner
st.subheader("🔍 SMS Security Scanner")

message = st.text_area(
    "Enter your SMS message:",
    placeholder="Paste a suspicious SMS message here...",
    height=150
)

if st.button("🛡️ Analyze Message"):

    if message.strip():

        # AI prediction
        prediction = model.predict([message])[0]

        # Detect suspicious phrases
        warning_signs = [
            "urgent",
            "verify your account",
            "click here",
            "claim your prize",
            "won a lottery",
            "bank details",
            "password",
            "otp",
            "free gift",
            "limited time",
            "send money",
            "account blocked"
        ]

        detected_signs = [
            word for word in warning_signs
            if word in message.lower()
        ]

        # Calculate indicative risk score
        if str(prediction).lower() == "spam":
            risk_score = 70
        else:
            risk_score = 10

        risk_score += min(len(detected_signs) * 5, 30)
        risk_score = min(risk_score, 100)

        # Save analysis in session history
        st.session_state.history.append({
            "Message": message,
            "Prediction": str(prediction),
            "Risk Score": f"{risk_score}/100"
        })

        # Security Analysis
        st.divider()
        st.subheader("📊 Security Analysis")

        st.subheader("📈 Message Risk Score")

        st.metric(
            "Indicative Risk Score",
            f"{risk_score}/100"
        )

        st.progress(risk_score / 100)

        if risk_score >= 70:
            st.error("🚨 HIGH RISK")
        elif risk_score >= 40:
            st.warning("⚠️ MEDIUM RISK")
        else:
            st.success("✅ LOW RISK")

        # AI classification
        if str(prediction).lower() == "spam":

            st.error("🚨 AI Classification: Potential Spam")

            st.write(
                "This message has been classified as spam. "
                "Avoid clicking suspicious links or sharing "
                "personal and banking information."
            )

            st.subheader("🔎 Why was this message flagged?")

            if detected_signs:
                for sign in detected_signs:
                    st.warning(f"Suspicious indicator: {sign}")
            else:
                st.write(
                    "The AI detected a spam-like pattern, "
                    "but no specific warning keyword was found."
                )

            # Safety Recommendations
            st.subheader("🛡️ Safety Recommendations")

            st.info(
                "Do not click suspicious links or share your OTP, "
                "password, or banking details. Verify unexpected "
                "requests through the official website or phone number."
            )

        else:

            st.success("✅ AI Classification: Normal")

            st.write(
                "The AI classified this message as normal. "
                "However, always verify unexpected requests "
                "independently."
            )

            if detected_signs:
                st.subheader("⚠️ Additional caution")

                for sign in detected_signs:
                    st.warning(f"Warning indicator: {sign}")

        st.caption(
            "Risk score is an indicative demonstration score, "
            "not a calibrated probability of fraud. "
            "AI predictions are not guarantees."
        )

    else:
        st.warning("Please enter a message first.")

# Message History
st.divider()
st.subheader("📜 Message History")

if st.session_state.history:

    history_df = pd.DataFrame(st.session_state.history)

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

    if st.button("🗑️ Clear History"):
        st.session_state.history = []
        st.rerun()

else:
    st.info("No messages analyzed yet.")

# Footer
st.divider()

st.markdown(
    "<center>🛡️ ScamSathi AI | Built for a Safer Digital India</center>",
    unsafe_allow_html=True
)
