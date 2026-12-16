# ScamSathi AI

ScamSathi is a dark-themed Streamlit cyber-safety app. It offers warning signals and recovery guidance, not a guarantee that a message, link, recording, or QR code is safe.

## Features

- **🔍 Message & AI Scanner:** Scores pasted messages in English, Hinglish, Hindi, or Punjabi with Gemini when configured, plus local scam-pattern and SMS-model checks. Displays categories, psychological triggers, explanations, decoy replies for flagged messages, and VirusTotal link reputation.
- **📱 UPI QR Safe-Sandbox:** Decodes uploaded QR screenshots locally and shows the encoded payee VPA, name, and amount. It does not open the payload or initiate a payment.
- **🎙️ Voice Note Detector:** Sends a user-selected audio recording to Gemini for transcription and scam-signal analysis.
- **🚨 I Already Clicked (Emergency):** Provides scenario-specific containment checklists and a complaint-summary draft for cybercrime.gov.in.
- A live **India Standard Time (IST)** clock and scan-history timestamps.

## Run locally on Windows

Install Python 3.12 from [python.org](https://www.python.org/downloads/) and select **Add Python to PATH** during setup. In VS Code, open the repository folder, choose **Terminal → New Terminal**, and run:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the local address printed by Streamlit, usually <http://localhost:8501>. Leave the terminal open while using the app and press **Ctrl+C** there to stop it. On Linux/macOS, activate `.venv` and run `python -m streamlit run app.py`.

## Configure API keys

Gemini features use the `gemini-4-hydrogen` model and require a Google AI API key. VirusTotal link reputation requires a VirusTotal API key. Create `.streamlit/secrets.toml` locally:

```toml
GEMINI_API_KEY = "your-google-ai-api-key"
VIRUSTOTAL_API_KEY = "your-virustotal-api-key"
```

Restart Streamlit after saving. `.streamlit/secrets.toml` is ignored by Git; **never commit API keys**. For hosted deployments, add these values in the host's secret settings instead.

If `GEMINI_API_KEY` is missing or Gemini analysis fails, message checks fall back to local rules and the existing SMS model. Voice transcription and Gemini complaint drafting need Gemini access; the emergency wizard still provides a local complaint template. If `VIRUSTOTAL_API_KEY` is missing, message scanning still works but link reputation is unavailable. The app also accepts the older `VT_API_KEY` name for VirusTotal.

## Privacy and safety

- When Gemini message analysis is enabled, the pasted message is sent to Google. For voice analysis, the selected audio is sent to Google only after **Analyze voice note** is clicked.
- Extracted URLs are sent to VirusTotal only when analyzing a message. Providers may retain submitted content; do not submit private messages, confidential URLs, or private recordings without permission.
- A VirusTotal “no detections” result and a low AI score do not prove safety. Review results and verify requests independently.
- QR images are decoded locally. UPI payee details and requested amounts are unverified; a UPI PIN authorizes a payment, not a receipt.
- The emergency wizard is general guidance, not a guarantee of recovery or legal advice. For suspected Indian financial cyber fraud, contact **1930** and your bank immediately. Submit reports through the official [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/). Never share an OTP, UPI PIN, CVV, password, or full card/account number.
- Complaint details are sent to Gemini only if the optional consent checkbox is selected and **Generate complaint summary** is clicked. Otherwise the app makes a local template.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_ai_defense test_active_defense test_link_checker
```
