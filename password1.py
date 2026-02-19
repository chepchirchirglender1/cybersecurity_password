import hashlib
import secrets # A more modern way to generate salts 
import re
import hmac # For secure hash comparisons
from getpass import getpass # This helps in the hiding of the password as they type

class SecuritySystem:
    def __init__(self):
        # Using a dictionary as a placeholder database
        self.user_db = {}
        self.max_attempts = 3

    def _generate_hash(self, password, salt=None):
        """Internal helper to handle the heavy lifting of hashing."""
        if salt is None:
            salt = secrets.token_bytes(16)
        
        # Using 120,000 iterations instead of 100,000 to vary the 'fingerprint'
        key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 120000)
        return salt, key

    def validate_password(self, password):
        """Checks complexity using Regex."""
        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
        return re.match(pattern, password)

    def create_account(self):
        print("\n--- ACCOUNT REGISTRATION ---")
        username = input("Choose a unique username: ").strip().lower()

        password = getpass("Set a strong password: ")
        if not self.validate_password(password):
            print("(!)This Password is weak. Use 8+ chars, upper, lower, digit, and symbol.")
            return

        salt, hashed_pw = self._generate_hash(password)
        self.user_db[username] = {
            "salt": salt,
            "hash": hashed_pw,
            "failed_tries": 0,
            "is_locked": False
        }
        print(f"User '{username}' successfully added.")

    def authenticate_user(self):
        print("\n--- SECURE LOGIN ---")
        username = input("Username: ").strip().lower()
        
        if username not in self.user_db:
            print("(!) Access Denied: User record not found.")
            return

        account = self.user_db[username]

        if account["is_locked"]:
            print("(!) SECURITY ALERT: This account is currently locked.")
            return

        password = getpass("Password: ")
        _, attempt_hash = self._generate_hash(password, account["salt"])

        # Using a secure comparison to prevent timing attacks
        if hmac.compare_digest(attempt_hash, account["hash"]):
            print(f"Access Granted. Welcome back, {username}!")
            account["failed_tries"] = 0
        else:
            account["failed_tries"] += 1
            remaining = self.max_attempts - account["failed_tries"]
            print(f"Invalid Password. {remaining} attempts left.")
            
            if account["failed_tries"] >= self.max_attempts:
                account["is_locked"] = True
                print("(!) Account locked due to security policy.")

# --- Application Entry Point ---
if __name__ == "__main__":
    system = SecuritySystem()
    
    while True:
        print("\n[1] Register | [2] Login | [3] Exit")
        cmd = input("Select Option: ")
        
        if cmd == '1':
            system.create_account()
        elif cmd == '2':
            system.authenticate_user()
        elif cmd == '3':
            break
        else:
            print("Unknown command.")