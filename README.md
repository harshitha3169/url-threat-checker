# URL Threat Checker

A beginner-friendly machine learning project in Python that predicts whether a URL is **malicious** (phishing/malware) or **benign** by inspecting only the URL text. It includes a command-line predictor and a dark-themed Flask web interface that runs locally in Google Chrome.

> **Safety Note:** The downloader only fetches public feed files as plain text, and the app only analyzes the URL string itself. Neither script ever opens, visits, or sends requests to any URL being checked.

## Project Structure

```text
url-threat-checker/
├── data/                    # Dataset CSV created by download_data.py
├── models/                  # Trained Random Forest model (url_model.joblib)
├── src/
│   ├── download_data.py     # Downloads public malicious & benign URL feeds
│   ├── features.py          # Extracts 12 numeric lexical features from a URL
│   ├── train.py             # Trains and evaluates the Random Forest model
│   └── predict.py           # CLI tool: python src/predict.py "http://example.com"
├── static/
│   ├── style.css            # Dark navy UI styles
│   └── script.js            # Form handling, SVG gauge, recent checks
├── templates/
│   └── index.html           # Main web page
├── app.py                   # Flask server
├── requirements.txt
└── README.md
```

## Setup & Run (Windows Command Prompt)

Open **Command Prompt** (`cmd`) in the project folder and run:

1. `python -m venv venv`
2. `venv\Scripts\activate`
3. `pip install -r requirements.txt`
4. `python src/download_data.py`
5. `python src/train.py`
6. `python app.py`

(Chrome opens automatically at `http://127.0.0.1:5000`. If it doesn't, open it manually.)

### Command-Line Usage

After running steps 1–5, you can also check URLs directly from the terminal:

```cmd
python src/predict.py "http://192.168.1.1/secure-login-verify-account.php"
```

## Known Dataset Limitation (v1)

The benign URLs come from the **Tranco Top 1M** list, which only provides bare domain names (turned into `https://domain`). In contrast, malicious URLs from feeds like URLhaus, OpenPhish, and PhishTank usually include full paths (such as `/login.php` or `/payload.exe`).

Because of this difference, a model trained on this dataset can partially rely on *"has a URL path = malicious"* and *"uses HTTPS without a path = benign"*. That makes test scores look higher than they would be on real-world benign URLs that have long paths (like a Wikipedia article or Google Docs link).
