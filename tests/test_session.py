import unittest
from Crypto.Random import get_random_bytes
from network.session import Session


class TestSession(unittest.TestCase):
    def setUp(self):
        d, m = get_random_bytes(8), get_random_bytes(16)
        self.client = Session(d, m, b"C")
        self.server = Session(d, m, b"S")

    def test_round_trip(self):
        pkt = self.client.seal(b"hello")
        self.assertEqual(self.server.unseal(pkt), b"hello")

    def test_multiple_messages_in_order(self):
        for i in range(5):
            msg = f"msg {i}".encode()
            self.assertEqual(self.server.unseal(self.client.seal(msg)), msg)

    def test_same_message_gives_different_ciphertext(self):
        self.assertNotEqual(self.client.seal(b"hello"), self.client.seal(b"hello"))

    def test_tampered_packet_rejected(self):
        pkt = bytearray(self.client.seal(b"hello"))
        pkt[15] ^= 1                                  # flip a bit in the ciphertext
        with self.assertRaises(ValueError):
            self.server.unseal(bytes(pkt))

    def test_replay_rejected(self):
        pkt = self.client.seal(b"hello")
        self.server.unseal(pkt)
        with self.assertRaises(ValueError):
            self.server.unseal(pkt)                   # same packet again

    def test_reflection_rejected(self):
        pkt = self.client.seal(b"hello")
        with self.assertRaises(ValueError):
            self.client.unseal(pkt)                   # client's own packet sent back to it

    def test_wrong_keys_rejected(self):
        other = Session(get_random_bytes(8), get_random_bytes(16), b"S")
        with self.assertRaises(ValueError):
            other.unseal(self.client.seal(b"hi"))

    def test_truncated_or_garbage_rejected(self):
        for bad in (b"", b"abc", get_random_bytes(40)):
            with self.assertRaises(ValueError):
                self.server.unseal(bad)


if __name__ == "__main__":
    unittest.main()