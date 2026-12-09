import os
import hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

def load_or_create_server_key(path, passphrase):
    """Load the server's RSA key, or create it on first run (stored encrypted)."""
    if os.path.exists(path):
        with open(path, "rb") as f:
            return RSA.import_key(f.read(), passphrase=passphrase)
    key = RSA.generate(2048)
    pem = key.export_key(passphrase=passphrase, pkcs=8,      # encrypt first, so a failure
                         protection="scryptAndAES128-CBC")   # doesn't leave an empty file
    with open(path, "wb") as f:
        f.write(pem)
    return key

def wrap(public_key_bytes, data):
    return PKCS1_OAEP.new(RSA.import_key(public_key_bytes)).encrypt(data)

def unwrap(private_key, blob):
    return PKCS1_OAEP.new(private_key).decrypt(blob)   # raises ValueError if invalid

def fingerprint(public_key_bytes):
    der = RSA.import_key(public_key_bytes).export_key("DER")
    h = hashlib.md5(der).hexdigest()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))