"""Phishing URL Detector: a small machine learning project."""
import csv
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

DATA_FILE = Path(__file__).parent / "urls.csv"
SUSPICIOUS_WORDS = ["login", "verify", "update", "secure", "account", "free", "bonus", "password"]


def parse(url):
    url = url.strip()
    return urlparse(url if "://" in url else "http://" + url)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def features(url):
    """Turn a URL into numbers that the model can learn from."""
    host = parse(url).hostname or ""
    return [
        len(url),
        host.count("."),
        host.count("-"),
        sum(c.isdigit() for c in url),
        int("@" in url),
        int(is_ip(host)),
        int(url.lower().startswith("https://")),
        sum(word in url.lower() for word in SUSPICIOUS_WORDS),
    ]


def reasons(url):
    """Warning signs in the URL, in plain English."""
    host = parse(url).hostname or ""
    found = []
    if is_ip(host):
        found.append("Uses an IP address instead of a domain name")
    if "@" in url:
        found.append("Contains '@', which can hide the real destination")
    if host.count("-") >= 2:
        found.append("Domain has many hyphens")
    if not is_ip(host) and host.count(".") >= 3:
        found.append("Too many subdomains")
    if len(url) > 75:
        found.append("URL is very long")
    if not url.lower().startswith("https://"):
        found.append("Does not start with https")
    words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if words:
        found.append("Suspicious words: " + ", ".join(words))
    return found


def train():
    with open(DATA_FILE, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    X = [features(r["url"]) for r in rows]
    y = [int(r["label"]) for r in rows]  # 1 = phishing, 0 = safe
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    score = accuracy_score(y_test, model.predict(X_test))
    print(f"Trained on {len(X_train)} URLs, tested on {len(X_test)}. Accuracy: {score:.0%}")
    return model


def main():
    model = train()
    while True:
        try:
            url = input("\nEnter a URL (or 'quit'): ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if url.lower() == "quit":
            break
        if not url:
            continue
        try:
            risk = model.predict_proba([features(url)])[0][1]
        except ValueError:
            print("That does not look like a valid URL.")
            continue
        verdict = "LIKELY PHISHING" if risk >= 0.5 else "No phishing pattern found"
        print(f"{verdict} (phishing score: {risk:.0%})")
        for reason in reasons(url):
            print(" -", reason)


if __name__ == "__main__":
    main()
