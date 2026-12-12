"""
Command-line interface to check whether a single URL is malicious or benign.

Usage:
    python src/predict.py "http://example.com"
"""

import os
import sys

import joblib
import pandas as pd

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(CURRENT_DIR)
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from features import FEATURE_NAMES, build_explanation, extract_features

MODEL_PATH = os.path.join(BASE_DIR, "models", "url_model.joblib")


def main() -> None:
    if len(sys.argv) < 2 or not sys.argv[1].strip():
        print('Usage: python src/predict.py "http://example.com"')
        sys.exit(1)

    url = sys.argv[1].strip()
    if len(url) > 2000:
        print("Error: URL is too long (maximum 2000 characters).")
        sys.exit(1)

    if not os.path.exists(MODEL_PATH):
        print(
            f"Error: Trained model not found at {MODEL_PATH}.\n"
            "Please run 'python src/train.py' first."
        )
        sys.exit(1)

    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]
    feature_names = bundle.get("feature_names", FEATURE_NAMES)

    feats = extract_features(url)
    X = pd.DataFrame([[feats[name] for name in feature_names]], columns=feature_names)

    malicious_prob = float(model.predict_proba(X)[0][1]) * 100.0
    is_malicious = malicious_prob >= 50.0
    verdict = "MALICIOUS" if is_malicious else "BENIGN"
    explanation = build_explanation(url, feats, is_malicious)

    print(f"URL        : {url}")
    print(f"Verdict    : {verdict}")
    print(f"Probability: {malicious_prob:.1f}% malicious")
    print(f"Reason     : {explanation}")


if __name__ == "__main__":
    main()
