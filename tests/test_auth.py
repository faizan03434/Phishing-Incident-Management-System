"""
test_auth.py — Tests for AuthService (registration, login, lockout,
hashing, role management, access control).
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.auth    import AuthService
from modules.storage import UserStorage


def _make_auth(tmp_dir: str) -> AuthService:
    cfg = {
        "pbkdf2_iterations": 1000,  # low for speed in tests
        "lockout": {"max_attempts": 5, "lockout_minutes": 5},
        "password_policy": {"min_length": 8, "require_digit": True, "require_letter": True},
    }
    store = UserStorage(tmp_dir)
    return AuthService(store, cfg)


class TestRegistration(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.auth = _make_auth(self.tmp)

    def test_valid_registration(self):
        ok, msg = self.auth.register("alice", "Password1")
        self.assertTrue(ok, msg)

    def test_duplicate_username_rejected(self):
        self.auth.register("alice", "Password1")
        ok, msg = self.auth.register("Alice", "Password2")
        self.assertFalse(ok)
        self.assertIn("taken", msg.lower())

    def test_username_too_short(self):
        ok, _ = self.auth.register("ab", "Password1")
        self.assertFalse(ok)

    def test_username_invalid_chars(self):
        ok, _ = self.auth.register("user name!", "Password1")
        self.assertFalse(ok)

    def test_password_too_short(self):
        ok, _ = self.auth.register("alice", "Pa1")
        self.assertFalse(ok)

    def test_password_no_digit(self):
        ok, _ = self.auth.register("alice", "PasswordOnly")
        self.assertFalse(ok)

    def test_password_no_letter(self):
        ok, _ = self.auth.register("alice", "12345678")
        self.assertFalse(ok)

    def test_password_not_stored_in_plaintext(self):
        self.auth.register("alice", "Password1")
        store = UserStorage(self.tmp)
        rows  = store.read_all_rows()
        for row in rows:
            self.assertNotIn("Password1", str(row))

    def test_admin_registration(self):
        ok, _ = self.auth.create_admin("admin1", "AdminPass1")
        self.assertTrue(ok)
        user = self.auth.get_user_public("admin1")
        self.assertEqual(user.role, "admin")


class TestLogin(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.auth = _make_auth(self.tmp)
        self.auth.register("alice", "Password1")

    def test_correct_login(self):
        ok, _ = self.auth.login("alice", "Password1")
        self.assertTrue(ok)
        self.assertIsNotNone(self.auth.current_user)

    def test_wrong_password(self):
        ok, _ = self.auth.login("alice", "WrongPass1")
        self.assertFalse(ok)

    def test_unknown_user(self):
        ok, _ = self.auth.login("nobody", "Password1")
        self.assertFalse(ok)

    def test_empty_password(self):
        ok, _ = self.auth.login("alice", "")
        self.assertFalse(ok)

    def test_logout_clears_session(self):
        self.auth.login("alice", "Password1")
        self.auth.logout()
        self.assertIsNone(self.auth.current_user)


class TestLoginLockout(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        cfg = {
            "pbkdf2_iterations": 1000,
            "lockout": {"max_attempts": 3, "lockout_minutes": 5},
            "password_policy": {"min_length": 8, "require_digit": True, "require_letter": True},
        }
        self.auth = AuthService(UserStorage(self.tmp), cfg)
        self.auth.register("alice", "Password1")

    def test_lockout_after_max_attempts(self):
        for _ in range(3):
            ok, _ = self.auth.login("alice", "Wrong1234")
            self.assertFalse(ok)
        # Next attempt should report lockout
        ok, msg = self.auth.login("alice", "Password1")
        self.assertFalse(ok)
        self.assertIn("locked", msg.lower())


class TestPasswordHashing(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.auth = _make_auth(self.tmp)

    def test_hash_is_deterministic(self):
        import os
        salt  = os.urandom(32)
        h1    = self.auth._hash_password("MyPass1", salt)
        h2    = self.auth._hash_password("MyPass1", salt)
        self.assertEqual(h1, h2)

    def test_different_salts_give_different_hashes(self):
        import os
        s1 = os.urandom(32)
        s2 = os.urandom(32)
        h1 = self.auth._hash_password("MyPass1", s1)
        h2 = self.auth._hash_password("MyPass1", s2)
        self.assertNotEqual(h1, h2)

    def test_verify_correct_password(self):
        import os
        salt  = os.urandom(32)
        h     = self.auth._hash_password("MyPass1", salt)
        self.assertTrue(self.auth._verify_password("MyPass1", salt.hex(), h))

    def test_verify_wrong_password(self):
        import os
        salt  = os.urandom(32)
        h     = self.auth._hash_password("MyPass1", salt)
        self.assertFalse(self.auth._verify_password("WrongPass1", salt.hex(), h))


class TestAccessControl(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.auth = _make_auth(self.tmp)
        self.auth.create_admin("admin1", "AdminPass1")
        self.auth.register("alice", "Password1")

    def test_list_users_requires_admin(self):
        self.auth.login("alice", "Password1")
        with self.assertRaises(PermissionError):
            self.auth.list_users()

    def test_list_users_as_admin(self):
        self.auth.login("admin1", "AdminPass1")
        users = self.auth.list_users()
        self.assertGreater(len(users), 0)

    def test_delete_user_requires_admin(self):
        self.auth.login("alice", "Password1")
        with self.assertRaises(PermissionError):
            self.auth.delete_user("alice")

    def test_change_role_requires_admin(self):
        self.auth.login("alice", "Password1")
        with self.assertRaises(PermissionError):
            self.auth.change_role("alice", "admin")

    def test_has_any_admin_true(self):
        self.assertTrue(self.auth.has_any_admin())

    def test_has_any_admin_false_when_empty(self):
        tmp2  = tempfile.mkdtemp()
        auth2 = _make_auth(tmp2)
        self.assertFalse(auth2.has_any_admin())


if __name__ == "__main__":
    unittest.main()
