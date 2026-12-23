# ScamSathi AI

ScamSathi is a Streamlit app that helps people review suspicious messages, links, and UPI QR codes. It provides warning signals and safety guidance; it cannot guarantee that a message or link is safe.

## What it does

- **Message & link scanner:** Classifies pasted message text and can check up to five extracted links against VirusTotal.
- **Scam tactics & help:** Highlights urgency, authority name-drops, reward bait, and threats, and links to official Indian reporting channels.
- **UPI QR safety:** Decodes an uploaded QR image locally and displays UPI payee and amount fields without opening the payload or initiating a payment.
- **Safe reply suggestions:** Offers three fixed, harmless responses when a message is flagged. Not replying is usually safest.

## Run locally on Windows

1. Install Python 3.12 from [python.org](https://www.python.org/downloads/). During setup, select **Add Python to PATH**.
2. Open the project folder in VS Code. Choose **Terminal → New Terminal** and confirm the terminal is in the folder containing `app.py`.
3. Create an environment and install the app's packages:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

4. Start the app:

   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run app.py
   ```

5. Open the local URL printed in the terminal, usually <http://localhost:8501>. Keep the terminal open while using the app; press **Ctrl+C** there to stop it.

If PowerShell says `python` is not recognized, install Python and reopen VS Code. Message analysis and the QR decoder work without a VirusTotal key; online link reputation checks do not.

## Enable VirusTotal link checks

Create a VirusTotal account and obtain an API key from its account settings. Never paste the key into source code or commit it to GitHub.

For a persistent **local** setup, create `.streamlit/secrets.toml` with:

```toml
VT_API_KEY = "paste-your-key-here"
```

This file is ignored by Git. Restart Streamlit after adding or changing the key. Alternatively, set `VT_API_KEY` as an environment variable before launching the app.

For a hosted app, add `VT_API_KEY` in the hosting provider's secret settings, then restart or redeploy. Do not put the key in a public repository.

When you analyze a message, the app sends extracted links—not the message text—to VirusTotal. VirusTotal may retain or share submitted URLs. Do not check private, one-time, or confidential links. Free API keys have usage limits. A clean or unknown scan is not proof that a link is safe.

## Safety notes

- Tactic highlighting uses keyword patterns. A match is a reason to pause and verify, not proof of fraud; scammers can impersonate legitimate organizations.
- For suspected financial cyber fraud in India, call **1930** and report at the [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/). Report unsolicited commercial messages through **1909** or see [TRAI](https://www.trai.gov.in/). Contact a bank using the details in its official app or on your card; RBI-regulated entity complaints can be submitted through the [RBI Complaint Management System](https://cms.rbi.org.in/).
- UPI QR values can be forged. Scanning a payment QR requests a payment; it does not receive money. Never enter your UPI PIN to receive funds. The QR tool decodes the uploaded image locally and does not open its contents.
- Safe replies are optional examples. Avoid engaging with suspected scammers or sharing personal information, OTPs, PINs, or payment details.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_active_defense test_link_checker
```
