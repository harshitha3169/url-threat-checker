"""
Flask web server for the URL Threat Checker.

Safety note: This application only inspects URL strings as text.
It NEVER opens, visits, or sends network requests to any submitted URL.
"""

import os
import sys
import threading
import webbrowser

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request

# Allow importing from src/
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from features import (
    FEATURE_NAMES,
    build_explanation,
    extract_features,
    format_features_for_ui,
)

MODEL_PATH = os.path.join(BASE_DIR, "models", "url_model.joblib")
MAX_URL_LENGTH = 2000

app = Flask(__name__)

# Load the trained model once at startup
model_bundle = None
if os.path.exists(MODEL_PATH):
    model_bundle = joblib.load(MODEL_PATH)
    print(f"Loaded trained model from {MODEL_PATH}")
else:
    print(
        f"Warning: Model file not found at {MODEL_PATH}. "
        "Run 'python src/train.py' first before checking URLs."
    )


@app.route("/", methods=["GET"])
def index():
    """Serve the main web interface."""
    return render_template("index.html")


@app.route("/api/check", methods=["POST"])
def check_url():
    """Analyze a submitted URL string and return the prediction as JSON."""
    if model_bundle is None:
        return (
            jsonify(
                {
                    "error": (
                        "Trained model not found. Please run 'python src/train.py' "
                        "in the terminal first, then restart the server."
                    )
                }
            ),
            503,
        )

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "url" not in data:
        return jsonify({"error": "Please enter a URL to check."}), 400

    url = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"error": "Please paste a URL before clicking Check URL."}), 400

    if len(url) > MAX_URL_LENGTH:
        return (
            jsonify(
                {
                    "error": (
                        f"URL is too long ({len(url)} characters). "
                        f"Please keep it under {MAX_URL_LENGTH} characters."
                    )
                }
            ),
            400,
        )

    model = model_bundle["model"]
    feature_names = model_bundle.get("feature_names", FEATURE_NAMES)

    # Extract lexical features purely from the URL text
    feats = extract_features(url)
    X = pd.DataFrame([[feats[name] for name in feature_names]], columns=feature_names)

    malicious_prob = round(float(model.predict_proba(X)[0][1]) * 100.0, 1)
    is_malicious = malicious_prob >= 50.0
    verdict = "MALICIOUS" if is_malicious else "BENIGN"

    return jsonify(
        {
            "url": url,
            "verdict": verdict,
            "probability": malicious_prob,
            "explanation": build_explanation(url, feats, is_malicious),
            "features": format_features_for_ui(url, feats),
        }
    )


def open_chrome(target_url: str) -> None:
    """Open Google Chrome to the local app URL (falls back to default browser)."""
    chrome_candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for path in chrome_candidates:
        if os.path.exists(path):
            webbrowser.register("chrome", None, webbrowser.BackgroundBrowser(path))
            webbrowser.get("chrome").open(target_url)
            return

    try:
        webbrowser.get("chrome").open(target_url)
    except webbrowser.Error:
        webbrowser.open(target_url)


if __name__ == "__main__":
    app_url = "http://127.0.0.1:5000"
    if os.environ.get("NO_BROWSER") != "1":
        threading.Timer(1.0, open_chrome, args=[app_url]).start()
    print(f"Starting URL Threat Checker at {app_url} ...")
    app.run(host="127.0.0.1", port=5000, debug=False)
