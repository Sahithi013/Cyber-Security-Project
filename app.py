from flask import Flask, render_template, request
import tldextract
import re

app = Flask(__name__)

def check_url(url):
    reasons = []
    if len(url) > 75:
        reasons.append("URL is too long")
    extracted = tldextract.extract(url)
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", extracted.domain):
        reasons.append("URL uses an IP address instead of domain")
    suspicious_keywords = ["login", "verify", "secure", "account", "update"]
    if any(word in url.lower() for word in suspicious_keywords):
        reasons.append("Contains suspicious keywords")
    if "@" in url or url.count("//") > 1:
        reasons.append("Contains '@' or multiple '//'")
    if reasons:
        return "⚠️ Suspicious URL", reasons
    return "✅ Safe URL", []

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    reasons = []
    if request.method == "POST":
        url = request.form["url"]
        result, reasons = check_url(url)
    return render_template("index.html", result=result, reasons=reasons)

if __name__ == "__main__":
    app.run(debug=True, port=8000)
