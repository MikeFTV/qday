import hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def new_session_key():
    return X25519PrivateKey.generate()

def new_signing_key():
    return Ed25519PrivateKey.generate()
