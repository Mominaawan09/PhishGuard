"""PhishGuard web application."""
import os

from flask import Flask, jsonify, render_template, request

import database
from crypto_utils import sha256_hex
from detector import analyze_url

app = Flask(__name__)
app.json.sort_keys = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

database.init_db()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    url = data.get("url") if isinstance(data, dict) else None

    if not isinstance(url, str):
        return jsonify({"error": "Please enter a URL."}), 400

    try:
        result = analyze_url(url)
        result["analysis"]["SHA-256"] = sha256_hex(result["url"])

        database.save_scan(
            result["url"],
            result["score"],
            result["status"]
        )

        return jsonify(result)

    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.route("/history")
def history():
    return render_template(
        "history.html",
        scans=database.get_history()
    )


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/health")
def health():
    return jsonify({"status": "running", "app": "PhishGuard"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)