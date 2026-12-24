# PhishGuard – Smart Phishing URL Detection System

**PhishGuard** is a Python-based web application designed to analyze URLs and identify potentially suspicious characteristics using a rule-based detection approach.

The system evaluates different URL features, calculates a risk score, and classifies URLs into three categories: Safe, Suspicious, and High Risk.

## Key Features

- **URL Analysis:** Examines URLs for potentially suspicious patterns.
- **Risk Scoring:** Assigns a risk score based on predefined detection rules.
- **URL Classification:** Categorizes URLs as Safe, Suspicious, or High Risk.
- **SHA-256 Hashing:** Generates a unique hash for URL integrity reference.
- **Feistel Encryption:** Demonstrates educational encryption techniques.
- **RSA Digital Signatures:** Supports integrity verification of stored scan records.
- **Scan History:** Stores scan records using SQLite.
- **Integrity Verification:** Verifies stored records through digital signatures.

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- Cryptography

## Project Structure

```text
PhishGuard/
│
├── app.py
├── database.py
├── detector.py
├── crypto_utils.py
├── requirements.txt
├── Procfile
├── .gitignore
├── README.md
│
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── about.html
│   └── history.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
│
└── screenshots/
    ├── home.png
    ├── history.png
    └── about.png
```
## Screenshots

### Home Page
![Home Page](screenshots/home.png)

### History Page
![History Page](screenshots/history.png)

### About Page
![About Page](screenshots/about.png)


## Installation and Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/Mominaawan09/PhishGuard.git
   ```

2. Navigate to the project directory:

   ```bash
   cd PhishGuard
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Run the application:

   ```bash
   python app.py
   ```

5. Open the local address displayed in your terminal in a web browser.

## How It Works

1. The user enters a URL.
2. PhishGuard analyzes its textual characteristics.
3. Detection rules calculate a risk score.
4. The URL is classified into a risk category.
5. Scan information is stored in the SQLite database with cryptographic integrity checks.

## Important Note

PhishGuard is an educational project. It analyzes URL characteristics only; it does not visit websites or inspect their actual content. Its rule-based results are indicative and may produce false positives or false negatives.

The Feistel implementation is for educational purposes and is not intended for protecting real-world sensitive data.

## Learning Outcomes

This project provided practical experience with:

- Information Security concepts
- Cryptographic hashing and encryption
- Digital signatures and integrity verification
- Python web development using Flask
- Database integration using SQLite

---

**Developed as an Information Security Academic Project.**
