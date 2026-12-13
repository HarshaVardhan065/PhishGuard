import streamlit as st
import joblib
import re
import ipaddress
from urllib.parse import urlparse

url_model = joblib.load("phishguard_model.pkl")

st.set_page_config(page_title="PhishGuard", page_icon="🛡️")

st.title("🛡️ PhishGuard")
st.subheader("Machine Learning-Based Phishing URL Detection")
st.write("Enter a website URL to analyse.")

def extract_url_features(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        ip = -1
    except ValueError:
        ip = 1

    length = 1 if len(url) < 54 else -1
    shortening = -1 if re.search(
        r"bit\.ly|tinyurl|goo\.gl|t\.co", hostname
    ) else 1
    at_symbol = -1 if "@" in url else 1
    double_slash = -1 if url.rfind("//") > 7 else 1
    prefix = -1 if "-" in hostname else 1
    subdomain_count = len(hostname.split(".")) - 2
    subdomain = -1 if subdomain_count > 1 else 1
    https_token = -1 if "https" in hostname else 1

    return [ip, length, shortening, at_symbol,
            double_slash, prefix, subdomain, https_token]

def check_warnings(url):
    warnings = []
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = parsed.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        warnings.append("Website uses an IP address.")
    except ValueError:
        pass

    if re.search(r"bit\.ly|tinyurl|goo\.gl|t\.co", hostname):
        warnings.append("URL uses a shortening service.")

    if "@" in url:
        warnings.append("URL contains an @ symbol.")

    if "-" in hostname:
        warnings.append("Domain contains a hyphen.")

    if len(url) > 75:
        warnings.append("URL is unusually long.")

    return warnings

url = st.text_input("Enter Website URL")

if st.button("Check Website"):
    if not url.strip():
        st.warning("Please enter a URL.")
    else:
        features = extract_url_features(url)
        prediction = url_model.predict([features])[0]
        warnings = check_warnings(url)

        st.subheader("Machine Learning Result")

        if prediction == -1:
            st.error("Potentially Phishing Website")
        else:
            st.success("Potentially Legitimate Website")

        st.subheader("Security Analysis")

        if warnings:
            st.warning("Suspicious characteristics detected:")
            for warning in warnings:
                st.write("⚠️", warning)
        else:
            st.info("No suspicious characteristics detected.")

        st.subheader("Final Security Verdict")

        if prediction == -1:
            st.error("🚨 POTENTIALLY PHISHING")
        elif warnings:
            st.warning("⚠️ CAUTION: SUSPICIOUS URL")
        else:
            st.success("✅ NO SUSPICIOUS PATTERNS DETECTED")

        st.caption(
            "Educational prototype only. Results cannot guarantee "
            "that a website is safe or malicious."
        )
