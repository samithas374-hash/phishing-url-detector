# Phishing URL Detector

A beginner machine learning project that checks whether a URL looks like a phishing link, and shows the warning signs it found.

## How it works
1. Turns each URL into simple features (length, hyphens, IP address, suspicious words and so on).
2. Trains a Random Forest model (scikit-learn) on labelled URLs.
3. Predicts a phishing score for the URL you enter.

## Run
    pip install -r requirements.txt
    python -m streamlit run app.py

Terminal version: `python phishing_detector.py`

## Limitations
- `urls.csv` is a tiny hand-made demo dataset (the phishing examples are fake), so the accuracy shown does not reflect real-world performance.
- It only reads the URL text. It does not visit the page.
- Do not rely on it to decide whether a real link is safe.

## Future improvements
- Train on a large public phishing URL dataset.
- Check many URLs at once from a CSV file.
