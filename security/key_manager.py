"""Key management helpers: where session keys come from and how key files are protected."""
import os
from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes

DES_KEY_LEN = 8
MAC_KEY_LEN = 16


def new_session_keys():
    """Return (des_key, mac_key): fresh random keys for ONE connection, never reused.
    The DES key and the MAC key are independent, so breaking one does not break the other."""
    while True:
        des_key = get_random_bytes(DES_KEY_LEN)
        try:
            DES.new(des_key, DES.MODE_CBC, iv=bytes(8))     # rejects DES weak keys
            break
        except ValueError:
            continue
    return des_key, get_random_bytes(MAC_KEY_LEN)


def restrict_file(path):
    """Make a key file readable by its owner only (rw-------). Best effort: Windows
    mostly ignores POSIX modes, so there the file's folder permissions are what protect it."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
