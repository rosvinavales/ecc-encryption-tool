"""
ECC encryption/decryption (ECIES-style) using the cryptography library.

Scheme:
  1. Recipient has an EC key pair (P-256).
  2. Sender generates an ephemeral EC key pair.
  3. ECDH(ephemeral_private, recipient_public) -> shared secret.
  4. HKDF-SHA256 turns the shared secret into an AES-256 key.
  5. AES-256-GCM encrypts the message (authenticated encryption).
  6. Output = ephemeral public key || nonce || ciphertext+tag.

Install:  pip install cryptography
"""
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
PUB_LEN = 65  # uncompressed P-256 point: 0x04 || X(32) || Y(32)
INFO = b"ecies-demo-v1"


def generate_keypair():
    private_key = ec.generate_private_key(CURVE)
    return private_key, private_key.public_key()


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=INFO,
    ).derive(shared_secret)


def _pub_to_bytes(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def encrypt(recipient_public_key, plaintext: bytes) -> bytes:
    eph_private = ec.generate_private_key(CURVE)
    eph_pub_bytes = _pub_to_bytes(eph_private.public_key())

    shared = eph_private.exchange(ec.ECDH(), recipient_public_key)
    key = _derive_key(shared, salt=eph_pub_bytes)

    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, eph_pub_bytes)
    return eph_pub_bytes + nonce + ciphertext


def decrypt(recipient_private_key, blob: bytes) -> bytes:
    eph_pub_bytes = blob[:PUB_LEN]
    nonce = blob[PUB_LEN:PUB_LEN + 12]
    ciphertext = blob[PUB_LEN + 12:]

    eph_public = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, eph_pub_bytes)
    shared = recipient_private_key.exchange(ec.ECDH(), eph_public)
    key = _derive_key(shared, salt=eph_pub_bytes)

    # Raises cryptography.exceptions.InvalidTag if tampered or wrong key
    return AESGCM(key).decrypt(nonce, ciphertext, eph_pub_bytes)


def save_keys(private_key, public_key, priv_path="private.pem", pub_path="public.pem",
              password: bytes | None = None):
    enc = (serialization.BestAvailableEncryption(password)
           if password else serialization.NoEncryption())
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            enc,
        ))
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


if __name__ == "__main__":
    # Recipient generates keys and shares only the public key
    priv, pub = generate_keypair()

    message = b"Hello, this is a secret message protected with ECC!"
    blob = encrypt(pub, message)
    print("Encrypted (hex):", blob.hex()[:80], "...")

    recovered = decrypt(priv, blob)
    print("Decrypted:", recovered.decode())
    assert recovered == message

    # Tamper test
    bad = bytearray(blob)
    bad[-1] ^= 1
    try:
        decrypt(priv, bytes(bad))
    except Exception as e:
        print("Tampered ciphertext rejected:", type(e).__name__)