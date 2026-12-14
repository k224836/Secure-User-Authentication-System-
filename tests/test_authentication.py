import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import utils
import server


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.users_file = root / "users.json"
        self.tokens_file = root / "token_store.json"
        self.users_patch = patch.object(utils, "USERS_FILE", self.users_file)
        self.tokens_patch = patch.object(utils, "TOKENS_FILE", self.tokens_file)
        self.users_patch.start()
        self.tokens_patch.start()

    def tearDown(self):
        self.users_patch.stop()
        self.tokens_patch.stop()
        self.temp_dir.cleanup()

    def test_password_hash_is_salted_and_verifiable(self):
        first = utils.make_password_record("CorrectHorseBatteryStaple!")
        second = utils.make_password_record("CorrectHorseBatteryStaple!")
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertTrue(utils.verify_password("CorrectHorseBatteryStaple!", first))
        self.assertFalse(utils.verify_password("wrong-password", first))

    def test_registration_login_token_verification_and_logout(self):
        registered = server.handle_action({"action": "register", "username": "alice", "password": "example-pass-123"})
        self.assertEqual(registered["status"], "success")
        duplicate = server.handle_action({"action": "register", "username": "alice", "password": "example-pass-123"})
        self.assertEqual(duplicate["status"], "error")

        login = server.handle_action({"action": "login", "username": "alice", "password": "example-pass-123"})
        self.assertEqual(login["status"], "success")
        verified = server.handle_action({"action": "verify_token", "token": login["token"]})
        self.assertEqual(verified["role"], "user")

        logout = server.handle_action({"action": "logout", "token": login["token"]})
        self.assertEqual(logout["status"], "success")
        invalid = server.handle_action({"action": "verify_token", "token": login["token"]})
        self.assertEqual(invalid["status"], "error")

    def test_registration_cannot_assign_admin_role(self):
        result = server.handle_action({"action": "register", "username": "bob", "password": "example-pass-123", "role": "admin"})
        self.assertEqual(result["status"], "success")
        stored = utils.load_json("users.json")
        self.assertEqual(stored["bob"]["role"], "user")


if __name__ == "__main__":
    unittest.main()
