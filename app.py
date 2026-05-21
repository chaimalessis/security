import streamlit as st
import joblib
import re
from bs4 import BeautifulSoup

# Load model and vectorizer
model = joblib.load("models/phishing_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

# Clean email text
def clean_text(text):
    text = str(text)
    text = text.lower()
    text = BeautifulSoup(text, "html.parser").get_text()
    text = re.sub(r"http\S+|www\S+", "", text)
    text = re.sub(r"\S+@\S+", "", text)
    text = re.sub(r"[^a-zA-Z\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text

# Detect simple security indicators
def detect_security_indicators(email):
    email = email.lower()
    indicators = []

    if "urgent" in email or "immediately" in email or "act now" in email:
        indicators.append("Urgency language detected")

    if "password" in email or "login" in email or "verify your account" in email:
        indicators.append("Credential request detected")

    if "http://" in email:
        indicators.append("Non-secure link detected")

    if "payment" in email or "bank" in email or "credit card" in email:
        indicators.append("Financial language detected")

    return indicators

# Calculate threat level
def get_threat_level(indicators):
    score = len(indicators)

    if score >= 3:
        return "HIGH"
    elif score == 2:
        return "MEDIUM"
    elif score == 1:
        return "LOW"
    else:
        return "SAFE"

# Analyze email
def analyze_email(email):
    clean_email = clean_text(email)
    email_vector = vectorizer.transform([clean_email])
    prediction = model.predict(email_vector)[0]

    indicators = detect_security_indicators(email)
    threat_level = get_threat_level(indicators)

    if prediction == 1:
        result = "Phishing Email"
    else:
        result = "Safe Email"

    return result, threat_level, indicators

# App interface
st.title("PhishShield AI")
st.subheader("AI-Assisted Email Threat Detection System")

email_input = st.text_area("Paste the email content here:")

if st.button("Analyze Email"):
    if email_input.strip() == "":
        st.warning("Please enter an email first.")
    else:
        result, threat_level, indicators = analyze_email(email_input)

        st.header("Email Security Report")

        st.write("**Classification:**", result)
        st.write("**Threat Level:**", threat_level)

        st.write("**Detected Indicators:**")
        if indicators:
            for item in indicators:
                st.write("-", item)
        else:
            st.write("- No suspicious indicators detected")

        st.write("**Recommended Action:**")
        if result == "Phishing Email" or threat_level in ["MEDIUM", "HIGH"]:
            st.error("Do not click links. Do not enter credentials. Report this email.")
        else:
            st.success("Email appears safe, but remain cautious.")