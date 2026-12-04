import os
import streamlit as st
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag, InvalidSignature


CURVE = ec.SECP256R1()
PUB_LEN = 65  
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


def sign(private_key, message: bytes) -> bytes:
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def verify(public_key, signature: bytes, message: bytes) -> bool:
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


st.set_page_config(page_title="ECC Interactive Demo", page_icon="🛡️", layout="wide")

st.title("🛡️ Elliptic Curve Cryptography (ECC) Demo")
st.markdown("Companion interactive tool for the **ECC Presentation (NIST P-256)**.")

if "priv_key" not in st.session_state:
    st.session_state.priv_key, st.session_state.pub_key = generate_keypair()

with st.sidebar:
    st.header("🔑 Active Key Pair (P-256)")
    st.caption("Slide 04 & 05: Scalar multiplication ($Q = dG$)")
    pub_hex = _pub_to_bytes(st.session_state.pub_key).hex()
    st.text_area("Public Key $Q$ (Hex):", value=pub_hex, height=100, disabled=True)
    
    if st.button("🔄 Generate New Key Pair"):
        st.session_state.priv_key, st.session_state.pub_key = generate_keypair()
        st.rerun()
    
    st.divider()
    st.info("💡 **Tip:** Re-generating keys will invalidate old signatures and ciphertexts.")

tab_encryption, tab_signatures = st.tabs([
    "🔒 Use Case 1: Confidentiality (ECDH + AES-GCM)", 
    "✍️ Use Case 2: Integrity & Origin (ECDSA Signatures)"
])

with tab_encryption:
    st.subheader("Use Case One: ECDH & Hybrid Encryption")
    st.caption("Demonstrating Slide 06: Both parties agree on a secret over an open network, derive a key via HKDF, and encrypt with AES-256-GCM.")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("#### 1. Encrypt Message")
        enc_input = st.text_area("Plaintext Message:", value="Secret message secured with ECC!", height=100)
        
        if st.button("Encrypt (ECDH + AES-GCM)"):
            if enc_input.strip():
                ciphertext_bytes = encrypt(st.session_state.pub_key, enc_input.encode("utf-8"))
                st.session_state.last_ciphertext = ciphertext_bytes.hex()
                st.success("Encrypted successfully!")
            else:
                st.warning("Please enter a message.")
                
        if "last_ciphertext" in st.session_state:
            st.text_area("Generated Ciphertext (Hex):", value=st.session_state.last_ciphertext, height=100)

    with col2:
        st.markdown("#### 2. Decrypt Ciphertext")
        dec_input = st.text_area("Paste Ciphertext (Hex):", value=st.session_state.get("last_ciphertext", ""), height=100)
        
        if st.button("Decrypt"):
            if dec_input.strip():
                try:
                    blob = bytes.fromhex(dec_input.strip())
                    decrypted_bytes = decrypt(st.session_state.priv_key, blob)
                    st.success("Decrypted Plaintext:")
                    st.info(decrypted_bytes.decode("utf-8"))
                except InvalidTag:
                    st.error("Decryption Failed: Authentication Tag Mismatch (InvalidTag). The ciphertext was tampered with or encrypted for a different key.")
                except Exception as e:
                    st.error(f"Error: {str(e)}")
            else:
                st.warning("Please paste hex ciphertext.")

with tab_signatures:
    st.subheader("Use Case Two: Digital Signatures (ECDSA)")
    st.caption("Demonstrating Slide 07: The private key signs a message hash; the public key verifies that it came from the owner and was not altered.")
    
    col3, col4 = st.columns(2)
    
    with col3:
        st.markdown("#### 1. Sign Message (Private Key)")
        sign_input = st.text_area("Message to Sign:", value="I authorize transaction #4092.", height=100)
        
        if st.button("Generate Signature (ECDSA)"):
            if sign_input.strip():
                sig_bytes = sign(st.session_state.priv_key, sign_input.encode("utf-8"))
                st.session_state.last_signature = sig_bytes.hex()
                st.session_state.signed_msg = sign_input
                st.success("Signature created with private key!")
            else:
                st.warning("Please enter a message to sign.")
                
        if "last_signature" in st.session_state:
            st.text_area("Signature DER (Hex):", value=st.session_state.last_signature, height=100)

    with col4:
        st.markdown("#### 2. Verify Signature (Public Key)")
        verify_msg = st.text_area("Message to Verify:", value=st.session_state.get("signed_msg", ""), height=100)
        verify_sig = st.text_area("Signature (Hex) to Verify:", value=st.session_state.get("last_signature", ""), height=100)
        
        if st.button("Verify Signature"):
            if verify_msg.strip() and verify_sig.strip():
                try:
                    sig_bytes = bytes.fromhex(verify_sig.strip())
                    is_valid = verify(st.session_state.pub_key, sig_bytes, verify_msg.encode("utf-8"))
                    
                    if is_valid:
                        st.success("✅ **Signature VALID!** Origin and integrity confirmed.")
                    else:
                        st.error("❌ **Signature INVALID!** The message was modified or signed by someone else.")
                except Exception as e:
                    st.error(f"Verification Error: {str(e)}")
            else:
                st.warning("Please provide both the message and signature.")
