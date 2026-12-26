import csv
import math
import pickle
import random
import re
import ipaddress
from urllib.parse import urlparse
from pathlib import Path

DATASET = Path("dataset.csv")
MODEL_FILE = Path("phishing_model.pkl")

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "banking", "password", "confirm",
    "free", "bonus", "signin", "wallet"
]


def extract_features(url):

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_count = sum(
        1 for word in SUSPICIOUS_WORDS
        if word in url.lower()
    )

    return [
        len(url),
        url.count("."),
        url.count("-"),
        url.count("@"),
        int(parsed.scheme.lower() == "https"),
        has_ip,
        suspicious_count
    ]


# Read dataset

data = []

with open(DATASET, "r", encoding="utf-8") as file:

    reader = csv.DictReader(file)

    if not {"url", "label"}.issubset(reader.fieldnames or []):
        raise ValueError("CSV needs url and label columns.")

    for row in reader:

        url = row["url"].strip()

        if not url:
            continue

        label = int(row["label"])

        if label not in [0, 1]:
            raise ValueError("Labels must be 0 or 1.")

        data.append((extract_features(url), label))


if len(data) < 10:
    raise ValueError(
        "Please add at least 10 labelled URL records."
    )

if set(label for _, label in data) != {0, 1}:
    raise ValueError(
        "Dataset must contain both classes."
    )


# Stratified training and testing split

random.seed(42)

class_zero = [
    item for item in data if item[1] == 0
]

class_one = [
    item for item in data if item[1] == 1
]

random.shuffle(class_zero)
random.shuffle(class_one)

def split_class(items):

    if len(items) < 2:
        raise ValueError(
            "Each class needs at least two records."
        )

    split_index = max(
        1,
        min(len(items) - 1, int(len(items) * 0.8))
    )

    return items[:split_index], items[split_index:]


zero_train, zero_test = split_class(class_zero)
one_train, one_test = split_class(class_one)

train_data = zero_train + one_train
test_data = zero_test + one_test

random.shuffle(train_data)
random.shuffle(test_data)


# Train Gaussian Naive Bayes

model = {}

for category in [0, 1]:

    samples = [
        features
        for features, label in train_data
        if label == category
    ]

    means = []
    variances = []

    for i in range(7):

        values = [sample[i] for sample in samples]

        mean = sum(values) / len(values)

        variance = sum(
            (value - mean) ** 2
            for value in values
        ) / len(values)

        means.append(mean)
        variances.append(max(variance, 1e-6))

    model[category] = {
        "prior": len(samples) / len(train_data),
        "mean": means,
        "variance": variances
    }


# Prediction

def predict(features):

    scores = {}

    for category in [0, 1]:

        details = model[category]

        score = math.log(details["prior"])

        for i, value in enumerate(features):

            mean = details["mean"][i]
            variance = details["variance"][i]

            score += (
                -0.5 * math.log(2 * math.pi * variance)
                - ((value - mean) ** 2) / (2 * variance)
            )

        scores[category] = score

    return max(scores, key=scores.get)


# Evaluate model

correct = 0

for features, actual in test_data:

    predicted = predict(features)

    if predicted == actual:
        correct += 1

accuracy = correct / len(test_data) * 100


# Save model

with open(MODEL_FILE, "wb") as file:
    pickle.dump(model, file)


print("\n================================")
print("       PHISHGUARD TRAINING")
print("================================")
print("Total records:", len(data))
print("Training records:", len(train_data))
print("Testing records:", len(test_data))
print("Accuracy: {:.2f}%".format(accuracy))
print("Model saved successfully!")
print("================================")