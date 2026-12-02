import getpass
import hashlib
import time


class LoginAttemptControlSystem:
    """Authenticates users while enforcing rate-limiting and temporary lockouts."""

    def __init__(self, max_attempts: int = 3, lockout_duration: int = 30) -> None:
        self.max_attempts = max_attempts
        self.lockout_duration = lockout_duration
        # Demo user database storing SHA-256 password hashes
        self._users = {
            "admin": self._hash_password("CyberSafe@2026"),
            "gobika": self._hash_password("Intern#Task5"),
        }
        self._failed_attempts: dict[str, int] = {}
        self._lockout_until: dict[str, float] = {}

    @staticmethod
    def _hash_password(password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def _remaining_lockout(self, username: str) -> int:
        """Return remaining lockout seconds for a user, or 0 if unlocked."""
        expiry = self._lockout_until.get(username, 0.0)
        remaining = expiry - time.time()
        if remaining > 0:
            return int(remaining) + 1
        if username in self._lockout_until:
            del self._lockout_until[username]
            self._failed_attempts[username] = 0
        return 0

    def authenticate(self, username: str, password: str) -> bool:
        """Validate credentials and enforce temporary lockout after repeated failures."""
        wait_seconds = self._remaining_lockout(username)
        if wait_seconds > 0:
            print(
                f"[LOCKED] Account '{username}' is temporarily locked. "
                f"Try again in {wait_seconds} second(s)."
            )
            return False

        stored_hash = self._users.get(username)
        if stored_hash and stored_hash == self._hash_password(password):
            self._failed_attempts[username] = 0
            print(f"[SUCCESS] Welcome, {username}! Access granted.")
            return True

        # Record failed attempt
        attempts = self._failed_attempts.get(username, 0) + 1
        self._failed_attempts[username] = attempts
        remaining_tries = self.max_attempts - attempts

        if remaining_tries <= 0:
            self._lockout_until[username] = time.time() + self.lockout_duration
            print(
                f"[ALERT] Maximum failed attempts ({self.max_attempts}) reached for '{username}'. "
                f"Access restricted for {self.lockout_duration} seconds."
            )
        else:
            print(
                f"[DENIED] Invalid username or password. "
                f"Remaining attempts before lockout: {remaining_tries}."
            )
        return False


def main() -> None:
    system = LoginAttemptControlSystem(max_attempts=3, lockout_duration=30)

    print("=== Login Attempt Control System ===")
    print("Demo accounts: admin / CyberSafe@2026  |  gobika / Intern#Task5")
    print("Type 'exit' as username to quit.\n")

    while True:
        username = input("Username: ").strip()
        if username.lower() == "exit":
            print("Exiting system.")
            break
        if not username:
            print("Username cannot be empty.\n")
            continue

        password = getpass.getpass("Password: ")
        authenticated = system.authenticate(username, password)
        print()

        if authenticated:
            break


if __name__ == "__main__":
    main()
