import struct
import hmac
import hashlib
from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

MIN_PACKET = 4 + 8 + 8 + 16   # seq + IV + one DES block + MD5 tag


class Session:
    def __init__(self, des_key, mac_key, role):   
        self.des_key, self.mac_key = des_key, mac_key
        self.send_dir = role
        self.recv_dir = b"S" if role == b"C" else b"C"
        self.send_seq = self.recv_seq = 0
        self.user = None                         

    def seal(self, plaintext):
        self.send_seq += 1
        seq = struct.pack(">I", self.send_seq)
        iv = get_random_bytes(8)
        ct = DES.new(self.des_key, DES.MODE_CBC, iv).encrypt(pad(plaintext, 8))
        tag = hmac.new(self.mac_key, self.send_dir + seq + iv + ct, hashlib.md5).digest()
        return seq + iv + ct + tag

    def unseal(self, packet):
        if len(packet) < MIN_PACKET or (len(packet) - 28) % 8 != 0:
            raise ValueError("malformed packet")
        seq, iv, ct, tag = packet[:4], packet[4:12], packet[12:-16], packet[-16:]
        want = hmac.new(self.mac_key, self.recv_dir + seq + iv + ct, hashlib.md5).digest()
        if not hmac.compare_digest(tag, want):            
            raise ValueError("bad MAC")
        n = struct.unpack(">I", seq)[0]
        if n != self.recv_seq + 1:                        
            raise ValueError("replay or out-of-order")
        self.recv_seq = n
        return unpad(DES.new(self.des_key, DES.MODE_CBC, iv).decrypt(ct), 8) 