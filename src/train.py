"""
Train a Random Forest model on data/urls.csv and evaluate its performance.
"""

import os
import sys

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

# Allow importing features.py whether run from project root or src/
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(CURRENT_DIR)
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from features import FEATURE_NAMES, extract_feature_vector

DATA_CSV = os.path.join(BASE_DIR, "data", "urls.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "url_model.joblib")


def main() -> None:
    if not os.path.exists(DATA_CSV):
        print(
            f"Error: Dataset not found at {DATA_CSV}.\n"
            "Please run 'python src/download_data.py' first to download the data."
        )
        sys.exit(1)

    print(f"Loading dataset from {DATA_CSV} ...")
    df = pd.read_csv(DATA_CSV)
    df = df.dropna(subset=["url", "label"])
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = df["label"].astype(int)

    print(f"Loaded {len(df):,} rows (Malicious: {(df['label'] == 1).sum():,}, Benign: {(df['label'] == 0).sum():,}).")
    print("Extracting lexical features from URLs ...")

    X = pd.DataFrame(
        [extract_feature_vector(u) for u in df["url"]],
        columns=FEATURE_NAMES,
    )
    y = df["label"]

    # Stratified random split keeps the same class ratio in train and test sets.
    # Note: In production, a time-based split (older URLs for training, newer URLs for
    # testing) is more realistic, but a random stratified split is fine for v1.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"Training Random Forest on {len(X_train):,} URLs (testing on {len(X_test):,}) ...")
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    # Evaluate on the held-out test set
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    print("\n=== Test Set Evaluation ===")
    print(f"Precision : {precision:.4f}")
    print("  -> Of all URLs the model flagged as malicious, how many actually were malicious.")
    print("  -> High precision means fewer false alarms on safe websites.")

    print(f"Recall    : {recall:.4f}")
    print("  -> Of all truly malicious URLs in the test set, how many the model caught.")
    print("  -> High recall means fewer dangerous links slip through undetected.")

    print(f"F1 Score  : {f1:.4f}")
    print("  -> The harmonic mean of precision and recall, balancing both false alarms and misses.")

    print(f"ROC-AUC   : {roc_auc:.4f}")
    print("  -> Measures how well the model ranks malicious URLs above benign ones across all thresholds (1.0 = perfect, 0.5 = random guess).")

    print("\nConfusion Matrix (rows = actual, columns = predicted):")
    print(f"  True Benign  (TN): {tn:,}  |  False Malicious (FP): {fp:,}")
    print(f"  False Benign (FN): {fn:,}  |  True Malicious  (TP): {tp:,}")
    print("  -> Shows exact counts of correct predictions vs. false alarms (FP) and missed threats (FN).")

    print("\nDetailed Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Benign (0)", "Malicious (1)"]))

    # Top 10 most important features
    importances = sorted(
        zip(FEATURE_NAMES, model.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )
    print("=== Top 10 Most Important Features ===")
    for rank, (feat, score) in enumerate(importances[:10], start=1):
        print(f"  {rank:2d}. {feat:<22s} {score:.4f}")

    # Save trained model
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump({"model": model, "feature_names": FEATURE_NAMES}, MODEL_PATH)
    print(f"\nSaved trained model to: {MODEL_PATH}")


if __name__ == "__main__":
    main()
