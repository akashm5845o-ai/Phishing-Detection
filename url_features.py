import re
from urllib.parse import urlparse


def extract_features(url):
    url = str(url).strip().lower()

    parsed = urlparse(url if "://" in url else "http://" + url)

    url_length = len(url)
    dots = url.count(".")
    hyphens = url.count("-")
    at_symbol = url.count("@")

    https = int(parsed.scheme == "https")

    ip_address = int(
        bool(re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', url))
    )

    suspicious_words_list = [
        "login", "verify", "update", "secure",
        "account", "banking", "password",
        "confirm", "free", "bonus", "signin",
        "wallet"
    ]

    suspicious_words = sum(
        1 for word in suspicious_words_list if word in url
    )

    return [
        url_length,
        dots,
        hyphens,
        at_symbol,
        https,
        ip_address,
        suspicious_words
    ]