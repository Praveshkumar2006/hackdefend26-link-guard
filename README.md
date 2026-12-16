# hackdefend26-link-guard
Malicious link checker for HackDefend'26
This can save millions of people getting scammed everyday 
Everyday we woke up with new story in hand,  that someone got scammed today, lets take a new step ahead and set and change many of lives with this AI tech innovation 

                                                 -----------------Key Feature------------------- 
1. SMS Scam Detection: Identifies spam and fraudulent messages using AI.
2. Malicious Link Detection: Checks suspicious URLs for potential threats.
3. AI/ML Analysis: Uses machine learning to classify suspicious content.
4. Instant Alerts: Displays warnings about potentially dangerous content.
5. Threat Explanation: Helps users understand why something is suspicious.
6. User-Friendly Website: Provides a simple and easy-to-use interface.

## Run locally

Install Python 3.10 or later, then open a terminal in the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

To enable link reputation checks, create a VirusTotal account and obtain an API key from its account settings. Set the key in PowerShell for the current terminal session:

```powershell
$env:VT_API_KEY = "your-virus-total-api-key"
.\.venv\Scripts\python.exe -m streamlit run app.py
```

If you do not set `VT_API_KEY`, SMS text analysis still works, but external link reputation checks are disabled. For deployment, configure `VT_API_KEY` as a secret environment variable instead of committing it to the repository.

Only extracted links are sent to VirusTotal when the user clicks **Analyze**; message text is not sent. Avoid checking private, one-time, or confidential links because VirusTotal may retain or share submitted URLs. The app checks at most five links per message. A malicious/suspicious verdict is a warning; a clean or unknown result is not proof that a link is safe.

## Active-defense tools

The app also includes a scam-tactic highlighter, official Indian reporting links, safe reply templates, and a local UPI QR decoder. The QR checker only decodes the uploaded image: it does not open links, launch a payment app, or make payments. Treat payee names and amounts as unverified, and remember that a UPI PIN authorizes a payment, not a payment receipt.

The tactic highlighter marks urgency, authority name-drops, reward bait, and threats as warning signs—not proof that a message is fraudulent. Verify claims independently using official portals and contacts.
                                          
