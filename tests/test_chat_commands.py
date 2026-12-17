import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from database import chat_db
from network import server


class TestChatCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patches = [
            mock.patch.object(chat_db, "CHAT_DB_PATH", Path(self.tmp.name) / "chat.json"),
            mock.patch.object(server.db, "user_exists", lambda u: u in {"mira", "omar", "farah"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.mira = SimpleNamespace(user="mira")
        self.omar = SimpleNamespace(user="omar")
        self.farah = SimpleNamespace(user="farah")
        server.online.clear()
        server.online.update({"mira": self.mira, "omar": self.omar})
        self.addCleanup(server.online.clear)
        self.sent = []
        p = mock.patch.object(server, "send_to", lambda s, t: self.sent.append((s.user, t)))
        p.start()
        self.addCleanup(p.stop)

    def test_msg_is_delivered_and_saved(self):
        self.assertEqual(server.cmd_msg(self.mira, "omar hello there"), "OK sent")
        self.assertEqual(self.sent, [("omar", "MSG mira hello there")])
        saved = chat_db.load_messages()
        self.assertEqual((saved[0]["sender"], saved[0]["receiver"], saved[0]["message"]),
                         ("mira", "omar", "hello there"))

    def test_msg_to_offline_user_is_not_saved(self):
        self.assertTrue(server.cmd_msg(self.mira, "farah hi").startswith("ERR"))
        self.assertEqual(chat_db.load_messages(), [])

    def test_history_shows_both_directions(self):
        server.cmd_msg(self.mira, "omar one")
        server.cmd_msg(self.omar, "mira two")
        reply = server.cmd_history(self.mira, "omar")
        self.assertTrue(reply.startswith("OK last 2 message(s) with omar"))
        self.assertIn("mira: one", reply)
        self.assertIn("omar: two", reply)

    def test_history_is_private(self):
        server.cmd_msg(self.mira, "omar secret")
        self.assertIn("no messages", server.cmd_history(self.farah, "omar"))
        self.assertNotIn("secret", server.cmd_history(self.farah, "mira"))

    def test_history_limited_to_recent_messages(self):
        for i in range(server.HISTORY_LIMIT + 5):
            server.cmd_msg(self.mira, f"omar m{i}")
        reply = server.cmd_history(self.mira, "omar")
        self.assertEqual(reply.count("\n"), server.HISTORY_LIMIT)
        self.assertIn(f"m{server.HISTORY_LIMIT + 4}", reply)
        self.assertNotIn("mira: m0\n", reply + "\n")

    def test_history_rejects_bad_input(self):
        self.assertTrue(server.cmd_history(self.mira, "").startswith("ERR"))
        self.assertTrue(server.cmd_history(self.mira, "../x").startswith("ERR"))
        self.assertEqual(server.cmd_history(self.mira, "nobody"), "ERR no such user")

    def test_history_empty(self):
        self.assertEqual(server.cmd_history(self.mira, "omar"), "OK no messages with omar")


if __name__ == "__main__":
    unittest.main()
