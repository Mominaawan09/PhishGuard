
"""Cryptography used by PhishGuard: SHA-256, Feistel cipher and RSA signatures."""

import os
import hashlib
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# Store keys in the configured persistent data directory
DATA_DIR = Path(
    os.environ.get(
        "PHISHGUARD_DATA_DIR",
        Path(__file__).resolve().parent
    )
)

KEY_DIR = DATA_DIR / "keys"

BLOCK = 16
ROUNDS = 8


# ---------- 1. SHA-256 hashing ----------
def sha256_hex(text):
    """Create a one-way SHA-256 fingerprint."""
    return hashlib.sha256(text.encode()).hexdigest()


# ---------- 2. Feistel cipher (educational use only) ----------
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def round_function(half, key, round_no):
    return hashlib.sha256(
        key + bytes([round_no]) + half
    ).digest()[:len(half)]


def feistel_block(block, key, round_numbers):
    left, right = block[:8], block[8:]

    for i in round_numbers:
        left, right = right, xor(
            left,
            round_function(right, key, i)
        )

    return right + left


def encrypt(text, key):
    """Encrypt text using the educational Feistel CBC construction."""
    data = text.encode()

    pad = BLOCK - len(data) % BLOCK
    data += bytes([pad]) * pad

    previous = secrets.token_bytes(BLOCK)
    output = previous

    for i in range(0, len(data), BLOCK):
        previous = feistel_block(
            xor(data[i:i + BLOCK], previous),
            key,
            range(ROUNDS)
        )
        output += previous

    return output.hex()


def decrypt(cipher_hex, key):
    """Decrypt text using reversed Feistel rounds."""
    raw = bytes.fromhex(cipher_hex)

    if len(raw) < 2 * BLOCK or len(raw) % BLOCK:
        raise ValueError("Damaged ciphertext")

    data = b""

    for i in range(BLOCK, len(raw), BLOCK):
        plain = feistel_block(
            raw[i:i + BLOCK],
            key,
            reversed(range(ROUNDS))
        )

        data += xor(plain, raw[i - BLOCK:i])

    pad = data[-1]

    if not 1 <= pad <= BLOCK or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Damaged ciphertext")

    return data[:-pad].decode()


# ---------- 3. Key management ----------
def feistel_key():
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    path = KEY_DIR / "feistel.key"

    if not path.exists():
        path.write_bytes(secrets.token_bytes(32))

    return path.read_bytes()


def private_key():
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    path = KEY_DIR / "rsa_private.pem"

    if not path.exists():
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            )
        )

    return serialization.load_pem_private_key(
        path.read_bytes(),
        password=None
    )


# ---------- 4. RSA digital signature ----------
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH
)


def sign(message):
    """Create a digital signature using the private key."""
    return private_key().sign(
        message.encode(),
        PSS,
        hashes.SHA256()
    ).hex()


def verify(message, signature_hex):
    """Verify a digital signature using the public key."""
    try:
        private_key().public_key().verify(
            bytes.fromhex(signature_hex),
            message.encode(),
            PSS,
            hashes.SHA256()
        )
        return True

    except (InvalidSignature, ValueError):
        return False
