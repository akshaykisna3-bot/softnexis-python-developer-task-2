import argparse
import base64
import json
import getpass
import os
from pathlib import Path
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_FILE = Path("vault.json")
ITERATIONS = 100000

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derives a 256-bit key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(master_password.encode())

def load_vault() -> dict:
    """Loads vault JSON or initializes a new vault structure."""
    if not VAULT_FILE.exists():
        salt = os.urandom(16)
        vault = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "entries": {}
        }
        save_vault(vault)
        return vault
    
    with open(VAULT_FILE, "r") as f:
        return json.load(f)

def save_vault(vault: dict):
    """Saves the vault object to vault.json."""
    with open(VAULT_FILE, "w") as f:
        json.dump(vault, f, indent=4)

def encrypt_data(key: bytes, plaintext: str) -> dict:
    """Encrypts text using AES-256-GCM."""
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return {
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

def decrypt_data(key: bytes, encrypted_obj: dict) -> str:
    """Decrypts ciphertext using AES-256-GCM."""
    aesgcm = AESGCM(key)
    nonce = base64.b64decode(encrypted_obj["nonce"])
    ciphertext = base64.b64decode(encrypted_obj["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")

# --- Command Handlers ---

def add_entry(site: str):
    master_pw = getpass.getpass("Set/Enter Master Password: ")
    username = input("Enter Username/Email: ")
    password = getpass.getpass("Enter Password to store: ")

    vault = load_vault()
    salt = base64.b64decode(vault["salt"])
    key = derive_key(master_pw, salt)

    encrypted_pw = encrypt_data(key, password)
    vault["entries"][site] = {
        "username": username,
        "password_data": encrypted_pw
    }
    save_vault(vault)
    print(f"✅ Entry saved successfully for '{site}'.")

def get_entry(site: str):
    vault = load_vault()
    if site not in vault["entries"]:
        print(f"❌ No entry found for '{site}'.")
        return

    master_pw = getpass.getpass("Enter Master Password: ")
    salt = base64.b64decode(vault["salt"])
    key = derive_key(master_pw, salt)

    entry = vault["entries"][site]
    try:
        decrypted_password = decrypt_data(key, entry["password_data"])
        print(f"\n🔑 Site: {site}")
        print(f"👤 Username: {entry['username']}")
        print(f"🔒 Password: {decrypted_password}\n")
    except Exception:
        print("❌ Decryption failed! Invalid Master Password.")

def list_entries():
    vault = load_vault()
    entries = vault.get("entries", {})
    if not entries:
        print("📂 Vault is empty.")
        return

    print("\n📜 Stored Vault Entries:")
    for site in entries:
        print(f"  • {site} (User: {entries[site]['username']})")
    print()

def delete_entry(site: str):
    vault = load_vault()
    if site not in vault["entries"]:
        print(f"❌ No entry found for '{site}'.")
        return

    del vault["entries"][site]
    save_vault(vault)
    print(f"🗑️ Entry deleted for '{site}'.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CLI Password Manager (AES-256-GCM)")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Add command
    parser_add = subparsers.add_parser("add", help="Add new entry")
    parser_add.add_argument("site", help="Domain/Site name (e.g. github.com)")

    # Get command
    parser_get = subparsers.add_parser("get", help="Retrieve entry")
    parser_get.add_argument("site", help="Domain/Site name")

    # List command
    subparsers.add_parser("list", help="List all sites")

    # Delete command
    parser_del = subparsers.add_parser("delete", help="Delete an entry")
    parser_del.add_argument("site", help="Domain/Site name")

    args = parser.parse_args()

    if args.command == "add":
        add_entry(args.site)
    elif args.command == "get":
        get_entry(args.site)
    elif args.command == "list":
        list_entries()
    elif args.command == "delete":
        delete_entry(args.site)
    else:
        parser.print_help()