import os
import math
import pickle
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for

from url_features import extract_features

app = Flask(__name__)
app.secret_key = "phishguard-secret-key"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")
DATABASE = os.path.join(BASE_DIR, "scans.db")


# ==========================================
# 1. LOAD TRAINED MODEL
# ==========================================

def load_model():
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            "phishing_model.pkl not found. Run python train_model.py first."
        )

    with open(MODEL_PATH, "rb") as file:
        loaded_model = pickle.load(file)

    return loaded_model


model = load_model()


# ==========================================
# 2. MODEL PREDICTION
# ==========================================

def predict_with_model(features):
    """
    Supports:
    - Dictionary model containing class statistics
    - A normal sklearn model with predict()
    """

    # Normal sklearn model
    if hasattr(model, "predict"):
        prediction = int(model.predict([features])[0])

        confidence = 0.0

        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba([features])[0]
            confidence = float(max(probabilities)) * 100

        return prediction, confidence

    # Dictionary-based Gaussian Naive Bayes model
    if isinstance(model, dict):

        # Support dictionaries containing a nested estimator
        for key in ("model", "classifier", "pipeline"):
            nested = model.get(key)
            if hasattr(nested, "predict"):
                prediction = int(nested.predict([features])[0])
                confidence = 0.0

                if hasattr(nested, "predict_proba"):
                    confidence = float(
                        max(nested.predict_proba([features])[0])
                    ) * 100

                return prediction, confidence

        scores = {}

        for class_label in (0, 1):
            stats = model.get(class_label, model.get(str(class_label)))

            if not isinstance(stats, dict):
                raise ValueError(
                    "Invalid model structure. Expected class statistics "
                    "for classes 0 and 1."
                )

            prior = float(stats["prior"])
            means = stats["mean"]
            variances = stats.get("variance", stats.get("var"))

            if variances is None:
                raise ValueError("Model variance values are missing.")

            if len(means) != len(features):
                raise ValueError(
                    f"Feature mismatch: model expects {len(means)} "
                    f"features but received {len(features)}."
                )

            if len(variances) != len(features):
                raise ValueError("Model variance feature count is incorrect.")

            # Gaussian Naive Bayes log probability
            score = math.log(max(prior, 1e-12))

            for value, mean, variance in zip(
                features, means, variances
            ):
                variance = max(float(variance), 1e-9)
                mean = float(mean)
                value = float(value)

                score += -0.5 * (
                    math.log(2 * math.pi * variance)
                    + ((value - mean) ** 2 / variance)
                )

            scores[class_label] = score

        # Convert log scores into probabilities
        highest = max(scores.values())

        probabilities = {
            label: math.exp(score - highest)
            for label, score in scores.items()
        }

        total = sum(probabilities.values())

        probabilities = {
            label: value / total
            for label, value in probabilities.items()
        }

        prediction = max(probabilities, key=probabilities.get)
        confidence = probabilities[prediction] * 100

        return prediction, confidence

    raise ValueError(
        "Unsupported model format. Check train_model.py."
    )


# ==========================================
# 3. DATABASE SETUP
# ==========================================

def initialize_database():

    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            confidence REAL,
            scanned_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


initialize_database()


# ==========================================
# 4. DATABASE CONNECTION
# ==========================================

def get_history():

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    rows = connection.execute("""
        SELECT id, url, result, confidence, scanned_at
        FROM scans
        ORDER BY id DESC
        LIMIT 20
    """).fetchall()

    connection.close()

    return [dict(row) for row in rows]


# ==========================================
# 5. HOME / DASHBOARD
# ==========================================

@app.route("/")
def home():

    connection = sqlite3.connect(DATABASE)

    total = connection.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    phishing = connection.execute(
        "SELECT COUNT(*) FROM scans WHERE result = 'Phishing'"
    ).fetchone()[0]

    safe = connection.execute(
        "SELECT COUNT(*) FROM scans WHERE result = 'Legitimate'"
    ).fetchone()[0]

    connection.close()

    history = get_history()

    return render_template(
        "index.html",
        result=None,
        confidence=None,
        scanned_url=None,
        error=None,
        total=total,
        phishing=phishing,
        safe=safe,
        history=history
    )


# ==========================================
# 6. SCAN WEBSITE
# ==========================================

@app.route("/scan", methods=["POST"])
def scan():

    url = request.form.get("url", "").strip()

    if not url:
        return render_template(
            "index.html",
            result=None,
            confidence=None,
            scanned_url=None,
            error="Please enter a website URL.",
            total=0,
            phishing=0,
            safe=0,
            history=get_history()
        )

    if len(url) > 2048:
        return render_template(
            "index.html",
            result=None,
            confidence=None,
            scanned_url=url,
            error="URL is too long.",
            total=0,
            phishing=0,
            safe=0,
            history=get_history()
        )

    try:
        # Extract the same seven features used in training
        features = extract_features(url)

        # Predict using the saved model
        prediction, confidence = predict_with_model(features)

        if prediction == 1:
            result = "Phishing"
        else:
            result = "Legitimate"

        # Save scan result
        connection = sqlite3.connect(DATABASE)

        connection.execute("""
            INSERT INTO scans
            (url, result, confidence, scanned_at)
            VALUES (?, ?, ?, ?)
        """, (
            url,
            result,
            round(confidence, 2),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()
        connection.close()

        # Refresh dashboard counters
        connection = sqlite3.connect(DATABASE)

        total = connection.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        phishing = connection.execute(
            "SELECT COUNT(*) FROM scans WHERE result='Phishing'"
        ).fetchone()[0]

        safe = connection.execute(
            "SELECT COUNT(*) FROM scans WHERE result='Legitimate'"
        ).fetchone()[0]

        connection.close()

        return render_template(
            "index.html",
            result=result,
            confidence=round(confidence, 2),
            scanned_url=url,
            error=None,
            total=total,
            phishing=phishing,
            safe=safe,
            history=get_history()
        )

    except Exception as error:

        print("SCANNING ERROR:", error)

        return render_template(
            "index.html",
            result=None,
            confidence=None,
            scanned_url=url,
            error=str(error),
            total=0,
            phishing=0,
            safe=0,
            history=get_history()
        )


# ==========================================
# 7. CLEAR SCAN HISTORY
# ==========================================

@app.route("/clear-history", methods=["POST", "GET"])
def clear_history():

    connection = sqlite3.connect(DATABASE)

    connection.execute("DELETE FROM scans")

    connection.commit()
    connection.close()

    return redirect(url_for("home"))


# ==========================================
# 8. RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )