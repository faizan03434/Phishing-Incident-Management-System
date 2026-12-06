"""
auth.py — Authentication and user-management service.

Security design
---------------
* Passwords are hashed with PBKDF2-HMAC-SHA256 (high iteration count,
  unique random salt per user).  Plain-text passwords are never stored
  or logged.
* Constant-time comparison via hmac.compare_digest to resist timing
  attacks.
* Login lockout: 5 consecutive failures lock the account for 5 minutes
  (durations come from config).
* Admin-only operations raise PermissionError when called by a
  non-admin; this guard lives inside AuthService, not only in the UI.
* The first-run admin setup is handled by the caller (main.py /
  PhishGuardApp) using create_admin() — no hardcoded password.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

from modules.models import User
from modules.storage import UserStorage
from modules.validators import validate_username, validate_password


class AuthService:
    """Provides registration, login, logout and user-management operations.

    Parameters
    ----------
    user_storage : UserStorage instance (injected via composition).
    config       : Dict slice with keys: pbkdf2_iterations, lockout.*,
                   password_policy.*.
    """

    def __init__(self, user_storage: UserStorage, config: dict) -> None:
        self._store      = user_storage
        self._cfg        = config
        self._iterations = config.get("pbkdf2_iterations", 260_000)
        lk               = config.get("lockout", {})
        self._max_fail   = int(lk.get("max_attempts", 5))
        self._lockout_m  = int(lk.get("lockout_minutes", 5))
        pp               = config.get("password_policy", {})
        self._min_len    = int(pp.get("min_length", 8))
        self._req_digit  = bool(pp.get("require_digit", True))
        self._req_letter = bool(pp.get("require_letter", True))
        self._current_user: Optional[User] = None

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def current_user(self) -> Optional[User]:
        """The currently logged-in User, or None."""
        return self._current_user

    @property
    def is_logged_in(self) -> bool:
        """True when a user session is active."""
        return self._current_user is not None

    # ------------------------------------------------------------------
    # Password hashing
    # ------------------------------------------------------------------

    def _hash_password(self, password: str, salt: bytes) -> str:
        """Return the PBKDF2-HMAC-SHA256 hex digest."""
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self._iterations,
        )
        return dk.hex()

    def _verify_password(self, password: str, salt_hex: str, stored_hash: str) -> bool:
        """Return True if password matches stored_hash (constant-time)."""
        salt = bytes.fromhex(salt_hex)
        computed = self._hash_password(password, salt)
        return hmac.compare_digest(computed, stored_hash)

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, username: str, password: str,
                 role: str = "user") -> tuple[bool, str]:
        """Register a new account.

        Returns
        -------
        (True, '') on success.
        (False, error_message) on failure.
        """
        # Validate username
        ok, msg = validate_username(username)
        if not ok:
            return False, msg

        # Validate password against configured policy
        ok, msg = validate_password(
            password,
            min_length=self._min_len,
            require_digit=self._req_digit,
            require_letter=self._req_letter,
        )
        if not ok:
            return False, msg

        # Case-insensitive duplicate check
        existing = self._store.find_one_by("username", username.lower())
        if existing:
            return False, f"Username '{username}' is already taken."

        # Hash password
        salt       = os.urandom(32)
        phash      = self._hash_password(password, salt)
        user_id    = uuid.uuid4().hex
        new_user   = User(
            user_id=user_id,
            username=username.lower(),
            password_hash=phash,
            salt=salt.hex(),
            role=role,
        )
        self._store.append_row(UserStorage.to_row(new_user))
        return True, ""

    # ------------------------------------------------------------------
    # Login / Logout
    # ------------------------------------------------------------------

    def login(self, username: str, password: str) -> tuple[bool, str]:
        """Attempt to start a session.

        Returns (True, '') on success, (False, message) on failure.
        Enforces lockout after repeated failures.
        """
        row = self._store.find_one_by("username", username.lower())
        if row is None:
            return False, "Invalid username or password."

        user = UserStorage.from_row(row)

        # Check lockout
        if user.locked_until:
            try:
                lock_dt = datetime.fromisoformat(user.locked_until)
                if datetime.now(timezone.utc) < lock_dt:
                    remaining = int((lock_dt - datetime.now(timezone.utc)).total_seconds() / 60) + 1
                    return False, (
                        f"Account locked. Try again in {remaining} minute(s)."
                    )
                else:
                    # Lockout expired — reset counters
                    self._store.update_by("username", user.username,
                                         {"failed_attempts": "0", "locked_until": ""})
                    user.failed_attempts = 0
                    user.locked_until    = ""
            except ValueError:
                pass

        # Verify password
        if not self._verify_password(password, user.salt, user.password_hash):
            new_fails = user.failed_attempts + 1
            updates: dict = {"failed_attempts": str(new_fails)}
            if new_fails >= self._max_fail:
                lock_until = (
                    datetime.now(timezone.utc) + timedelta(minutes=self._lockout_m)
                ).isoformat()
                updates["locked_until"] = lock_until
                self._store.update_by("username", user.username, updates)
                return False, (
                    f"Too many failed attempts. Account locked for "
                    f"{self._lockout_m} minute(s)."
                )
            self._store.update_by("username", user.username, updates)
            remaining_allowed = self._max_fail - new_fails
            return False, (
                f"Invalid username or password. "
                f"{remaining_allowed} attempt(s) remaining."
            )

        # Success — reset failure counter
        self._store.update_by("username", user.username,
                              {"failed_attempts": "0", "locked_until": ""})
        # Re-fetch user with fresh state
        updated_row = self._store.find_one_by("username", user.username)
        self._current_user = UserStorage.from_row(updated_row)
        return True, ""

    def logout(self) -> None:
        """End the current session."""
        self._current_user = None

    # ------------------------------------------------------------------
    # User management (admin-only)
    # ------------------------------------------------------------------

    def _require_admin(self) -> None:
        """Raise PermissionError if the caller is not an admin."""
        if self._current_user is None or not self._current_user.is_admin():
            raise PermissionError("Admin privileges required.")

    def list_users(self) -> list[User]:
        """Return all registered users.  Admin only.

        Raises PermissionError if called by a non-admin.
        """
        self._require_admin()
        return [UserStorage.from_row(r) for r in self._store.read_all_rows()]

    def get_user(self, username: str) -> Optional[User]:
        """Look up a user by username (case-insensitive).  Admin only."""
        self._require_admin()
        row = self._store.find_one_by("username", username.lower())
        return UserStorage.from_row(row) if row else None

    def change_role(self, username: str, new_role: str) -> tuple[bool, str]:
        """Change a user's role.  Admin only."""
        self._require_admin()
        if new_role not in ("admin", "user"):
            return False, "Role must be 'admin' or 'user'."
        ok = self._store.update_by("username", username.lower(), {"role": new_role})
        if not ok:
            return False, f"User '{username}' not found."
        return True, f"Role for '{username}' updated to '{new_role}'."

    def delete_user(self, username: str) -> tuple[bool, str]:
        """Delete a user account.  Admin only."""
        self._require_admin()
        if username.lower() == self._current_user.username:
            return False, "You cannot delete your own account."
        ok = self._store.delete_by("username", username.lower())
        if not ok:
            return False, f"User '{username}' not found."
        return True, f"User '{username}' deleted."

    def unlock_user(self, username: str) -> tuple[bool, str]:
        """Manually unlock a locked account.  Admin only."""
        self._require_admin()
        ok = self._store.update_by(
            "username", username.lower(),
            {"failed_attempts": "0", "locked_until": ""}
        )
        if not ok:
            return False, f"User '{username}' not found."
        return True, f"User '{username}' unlocked."

    def has_any_admin(self) -> bool:
        """Return True if at least one admin account exists (no auth check)."""
        for row in self._store.read_all_rows():
            if row.get("role") == "admin":
                return True
        return False

    def create_admin(self, username: str, password: str) -> tuple[bool, str]:
        """Create the first admin account (no auth check; called at first run)."""
        return self.register(username, password, role="admin")

    def get_user_public(self, username: str) -> Optional[User]:
        """Look up a user by username without admin check (for internal use)."""
        row = self._store.find_one_by("username", username.lower())
        return UserStorage.from_row(row) if row else None
