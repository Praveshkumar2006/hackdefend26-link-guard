
import zipfile
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

print("Loading SMS dataset...")

# Read dataset directly from ZIP
with zipfile.ZipFile("data_new/SMSSpamCollection.zip") as z:
    with z.open("SMSSpamCollection") as file:
        data = pd.read_csv(
            file,
            sep="\t",
            header=None,
            names=["label", "message"],
            encoding="latin-1"
        )

print("Dataset loaded!")
print("\nDataset size:", len(data))
print("\nClass distribution:")
print(data["label"].value_counts())

# Separate input messages and labels
X = data["message"]
y = data["label"]

# Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Build machine learning pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        stop_words="english"
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced"
    ))
])

print("\nTraining AI model...")

model.fit(X_train, y_train)

# Evaluate on unseen test messages
predictions = model.predict(X_test)

print("\nMODEL EVALUATION")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save the newly trained model separately
joblib.dump(model, "model/spam_model_v2.joblib")

print("\nNew model saved successfully!")
print("File: model/spam_model_v2.joblib")
