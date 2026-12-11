import os
from getpass import getpass

from suite import key_management, public_key
from suite.authentication import UserStore

os.makedirs("data", exist_ok=True)
store = UserStore("data/users.db")
username = input("Enter username: ")
password = getpass("Enter password: ")
priv, pub = public_key.generate_keypair()
store.register(username, password, pub)
key_management.save_private_key(f"data/{username}_priv.pem", priv, password)
print(
    f"User {username} registered successfully. Private key saved to data/{username}_priv.pem"
)
