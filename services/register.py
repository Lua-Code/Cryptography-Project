import os
from getpass import getpass

from suite.authentication import UserStore, register_user
from suite.errors import CryptoError


def main():
    os.makedirs("data", exist_ok=True)
    username = input("Enter username: ")
    password = getpass("Enter password: ")
    try:
        path = register_user(UserStore("data/users.db"), "data", username, password)
    except (CryptoError, OSError, ValueError) as e:
        print(f"Registration failed: {e}")
        return
    print(f"User {username} registered successfully. Private key saved to {path}")


if __name__ == "__main__":
    main()
