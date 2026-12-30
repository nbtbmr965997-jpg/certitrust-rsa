# verification.py - RSA Public Key Verification Engine
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
import hashlib
import base64

def calculate_hash(certificate_data):
    """Re-calculate SHA-256 hash of the submitted certificate data."""
    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")
    return hashlib.sha256(certificate_data).hexdigest()

def load_public_key_from_file(filepath="keys/public_key.pem"):
    with open(filepath, "rb") as key_file:
        return serialization.load_pem_public_key(key_file.read())

def verify_certificate(certificate_data, signature_b64, public_key):
    """Verify certificate data against a Base64-encoded RSA signature."""
    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")

    try:
        signature_bytes = base64.b64decode(signature_b64, validate=True)
        public_key.verify(
            signature_bytes,
            certificate_data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except (InvalidSignature, ValueError, TypeError, Exception):
        return False
