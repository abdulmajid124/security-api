from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import html
import os

app = Flask(__name__)
CORS(app)

# -----------------------------
# Spam Detection Function
# -----------------------------
def detect_spam(text):
    confidence = 0.0

    # 1️⃣ Repetitive text
    words = text.split()
    unique_words = set(words)

    if len(words) > 0 and (len(unique_words) / len(words)) < 0.5:
        confidence += 0.4

    # 2️⃣ Promotional keywords
    promo_words = ["buy now", "free", "discount", "offer", "click here"]

    for word in promo_words:
        if word in text.lower():
            confidence += 0.3

    # 3️⃣ Link spam
    if "http://" in text or "https://" in text or "www." in text:
        confidence += 0.4

    return min(confidence, 1.0)


# -----------------------------
# Sanitization Function (XSS safe)
# -----------------------------
def sanitize_output(text):
    return html.escape(text)


# -----------------------------
# Logging Function
# -----------------------------
def log_security_event(user_id, reason):
    print(f"🚨 SECURITY EVENT → User: {user_id} | Reason: {reason}")



@app.route("/", methods=["GET"])
def home():
    return "Security API Running ✅"

# -----------------------------
# API Endpoint
# -----------------------------
@app.route("/security-validation", methods=["POST"])
def security_validation():

    try:
        data = request.get_json()

        # Input validation
        if not data or "userId" not in data or "input" not in data:
            return jsonify({
                "blocked": True,
                "reason": "Invalid request payload"
            }), 400

        user_id = data["userId"]
        user_input = data["input"]

        # Spam detection
        confidence = detect_spam(user_input)

        if confidence > 0.9:
            log_security_event(user_id, "Spam detected")

            return jsonify({
                "blocked": True,
                "reason": "Spam detected",
                "confidence": confidence
            }), 400

        # Sanitization
        clean_text = sanitize_output(user_input)

        return jsonify({
            "blocked": False,
            "reason": "Input passed all security checks",
            "sanitizedOutput": clean_text,
            "confidence": confidence
        }), 200

    except Exception:
        return jsonify({
            "blocked": True,
            "reason": "Internal validation error"
        }), 500


# -----------------------------
# Run Server
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True)
