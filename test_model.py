
import joblib

print("Loading new ScamSathi AI model...")

model = joblib.load("model/spam_model_v2.joblib")

print("New model loaded successfully!")

messages = [
    "Congratulations! You won a lottery. Claim your prize now!",
    "Hello, how are you? See you tomorrow.",
    "URGENT! Verify your bank account immediately.",
    "Your account has been credited with salary."
]

for message in messages:
    prediction = model.predict([message])[0]

    print("\nMessage:", message)
    print("Prediction:", prediction)
    print("-" * 50)
