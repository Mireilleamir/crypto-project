import os
import stat
import tempfile
import unittest

from security.key_manager import new_session_keys, restrict_file


class TestKeyManager(unittest.TestCase):
    def test_key_lengths(self):
        des_key, mac_key = new_session_keys()
        self.assertEqual(len(des_key), 8)
        self.assertEqual(len(mac_key), 16)

    def test_keys_are_fresh_every_time(self):
        self.assertNotEqual(new_session_keys(), new_session_keys())

    def test_des_and_mac_keys_are_independent(self):
        des_key, mac_key = new_session_keys()
        self.assertNotEqual(des_key, mac_key[:8])

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_restrict_file_is_owner_only(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        try:
            os.chmod(path, 0o644)
            restrict_file(path)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        finally:
            os.remove(path)

    def test_restrict_file_ignores_missing_file(self):
        restrict_file("this_file_does_not_exist.pem")      # must not raise


if __name__ == "__main__":
    unittest.main()
