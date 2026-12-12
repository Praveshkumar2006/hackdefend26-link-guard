
import streamlit as st
import joblib

# Load our trained AI model
model = joblib.load("model/spam_model.joblib")

# Website settings
st.set_page_config(
    page_title="ScamSathi AI",
    page_icon="🛡️",
    layout="centered"
)

# Website heading
st.title("🛡️ ScamSathi AI")
st.subheader("AI-Powered Scam Detection System")

st.write(
    "Check suspicious SMS messages before "
    "responding to them or interacting with links."
)

st.divider()

# Message input
message = st.text_area(
    "Paste your suspicious message here:",
    placeholder="Enter your SMS message..."
)

# Analyze button
if st.button("Analyze Message"):

    if message.strip():

        prediction = model.predict([message])[0]

        st.subheader("Analysis Result")

        if prediction == "spam":
            st.warning("⚠️ Potential Spam Message")

        else:
            st.success("Normal Message")

        st.caption(
            "AI predictions are not guarantees. "
            "Always verify suspicious requests independently."
        )

    else:
        st.warning("Please enter a message first.")
