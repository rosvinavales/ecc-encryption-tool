import os
import streamlit as st
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag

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
    nonce = blob[PUB_LEN : PUB_LEN + 12]
    ciphertext = blob[PUB_LEN + 12 :]

    eph_public = ec.EllipticCurvePublicKey.from_encoded_point(
        CURVE, eph_pub_bytes
    )
    shared = recipient_private_key.exchange(ec.ECDH(), eph_public)
    key = _derive_key(shared, salt=eph_pub_bytes)

    return AESGCM(key).decrypt(nonce, ciphertext, eph_pub_bytes)



st.set_page_config(page_title="ECIES Encryption Tool", page_icon="🔐")

st.title("🔐 ECC / ECIES Encryption Tool")
st.markdown("Hybrid encryption using **ECDH (P-256)**, **HKDF-SHA256**, and **AES-256-GCM**.")


if "priv_key" not in st.session_state:
    st.session_state.priv_key, st.session_state.pub_key = generate_keypair()

with st.sidebar:
    st.header("🔑 Recipient Key Pair")
    pub_hex = _pub_to_bytes(st.session_state.pub_key).hex()
    st.text_area("Recipient Public Key (Hex):", value=pub_hex, height=100, disabled=True)
    
    if st.button("🔄 Generate New Key Pair"):
        st.session_state.priv_key, st.session_state.pub_key = generate_keypair()
        st.rerun()


tab1, tab2 = st.tabs(["🔒 Encrypt Message", "🔓 Decrypt Ciphertext"])

with tab1:
    st.subheader("Encrypt")
    message_input = st.text_area("Plaintext Message:", placeholder="Type a secret message here...")
    
    if st.button("Encrypt Message"):
        if not message_input.strip():
            st.warning("Please enter a message to encrypt.")
        else:
            encrypted_bytes = encrypt(st.session_state.pub_key, message_input.encode("utf-8"))
            st.success("Message Encrypted Successfully!")
            st.text_area("Ciphertext (Hex):", value=encrypted_bytes.hex(), height=120)

with tab2:
    st.subheader("Decrypt")
    hex_input = st.text_area("Ciphertext (Hex):", placeholder="Paste the encrypted hex string here...")
    
    if st.button("Decrypt Ciphertext"):
        if not hex_input.strip():
            st.warning("Please paste ciphertext to decrypt.")
        else:
            try:
                blob = bytes.fromhex(hex_input.strip())
                decrypted_bytes = decrypt(st.session_state.priv_key, blob)
                st.success("Message Decrypted Successfully!")
                st.write("**Decrypted Plaintext:**")
                st.info(decrypted_bytes.decode("utf-8"))
            except InvalidTag:
                st.error("Decryption failed: Authentication tag invalid! The message was tampered with or the wrong key was used.")
            except Exception as e:
                st.error(f"Error: {str(e)}")