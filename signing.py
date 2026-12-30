# signing.py - SHA-256 Hashing and RSA Digital Signing Module
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import hashlib
import base64

def create_hash(certificate_data):
    """Generate SHA-256 hash of the certificate data."""
    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")
    return hashlib.sha256(certificate_data).hexdigest()

def sign_certificate(certificate_data, private_key):
    """Sign the certificate data using the RSA private key and return Base64 signature."""
    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")

    signature = private_key.sign(
        certificate_data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return base64.b64encode(signature).decode("utf-8")
