
"""All SQLite database operations for PhishGuard."""

import os
import sqlite3

from contextlib import closing
from datetime import datetime
from pathlib import Path

import crypto_utils


# Store database in the configured persistent data directory
DATA_DIR = Path(
    os.environ.get(
        "PHISHGUARD_DATA_DIR",
        Path(__file__).resolve().parent
    )
)

DB_PATH = DATA_DIR / "scan_history.db"


def connect():
    """Connect to the SQLite database."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    return conn


def init_db():
    """Create the scan history table if it does not exist."""

    with closing(connect()) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS secure_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_encrypted TEXT NOT NULL,
                url_hash TEXT NOT NULL,
                score INTEGER NOT NULL,
                status TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                signature TEXT NOT NULL
            )
        """)


def record_text(url_hash, score, status, scanned_at):
    """Create the exact record text used for digital signatures."""

    return f"{url_hash}|{score}|{status}|{scanned_at}"


def save_scan(url, score, status):
    """Encrypt, hash and digitally sign a scan record."""

    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    url_hash = crypto_utils.sha256_hex(url)

    encrypted = crypto_utils.encrypt(
        url,
        crypto_utils.feistel_key()
    )

    signature = crypto_utils.sign(
        record_text(
            url_hash,
            score,
            status,
            scanned_at
        )
    )

    with closing(connect()) as conn, conn:
        conn.execute(
            """
            INSERT INTO secure_scans
            (url_encrypted, url_hash, score, status, scanned_at, signature)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                encrypted,
                url_hash,
                score,
                status,
                scanned_at,
                signature
            )
        )


def get_history(limit=50):
    """Retrieve scan history and verify record integrity."""

    with closing(connect()) as conn:
        rows = conn.execute(
            """
            SELECT *
            FROM secure_scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

    history = []

    for row in rows:
        item = dict(row)

        try:
            item["url"] = crypto_utils.decrypt(
                row["url_encrypted"],
                crypto_utils.feistel_key()
            )

        except (ValueError, UnicodeDecodeError):
            item["url"] = "(could not decrypt)"

        signed = record_text(
            row["url_hash"],
            row["score"],
            row["status"],
            row["scanned_at"]
        )

        item["verified"] = (
            item["url"] != "(could not decrypt)"
            and crypto_utils.sha256_hex(item["url"]) == row["url_hash"]
            and crypto_utils.verify(signed, row["signature"])
        )

        history.append(item)

    return history
