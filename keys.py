# keys.py - RSA-2048 Key Generation Module
import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

KEYS_DIR = "keys"
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")

def generate_rsa_keys():
    """Generate RSA-2048 public and private keys in PEM format."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem

def save_keys(private_pem, public_pem):
    os.makedirs(KEYS_DIR, exist_ok=True)
    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_pem)
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_pem)

def load_private_key(filepath=PRIVATE_KEY_PATH):
    with open(filepath, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_public_key(filepath=PUBLIC_KEY_PATH):
    with open(filepath, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def ensure_keys_exist():
    if not (os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH)):
        priv, pub = generate_rsa_keys()
        save_keys(priv, pub)

if __name__ == "__main__":
    print("Generating RSA Keys...")
    private_pem, public_pem = generate_rsa_keys()
    save_keys(private_pem, public_pem)
    print("RSA Private Key saved to:", PRIVATE_KEY_PATH)
    print("RSA Public Key saved to:", PUBLIC_KEY_PATH)
