# CLI Password Manager (AES-256-GCM)

**Domain:** Python Developer  
**Internship Program:** SoftNexis Internship  

---

## 📌 Project Overview
A secure command-line password manager built with Python that encrypts and stores credentials safely using **AES-256-GCM** encryption and **PBKDF2** key derivation.

---

## 🛠️ Features
- **AES-256-GCM Encryption:** Secures plain-text passwords using authenticated symmetric encryption.
- **Key Derivation (PBKDF2):** Uses PBKDF2-HMAC-SHA256 with 100,000 iterations to derive keys from a master password.
- **Local Storage (`vault.json`):** Persists encrypted passwords and nonces in structured JSON.
- **CLI Commands (`argparse`):**
  - `add <site>`: Store new credentials securely.
  - `get <site>`: Decrypt and retrieve stored passwords using your master password.
  - `list`: Show all stored service entries.
  - `delete <site>`: Remove a saved credential entry.

---

## 🚀 How to Run
1. Install dependencies:
   ```bash
   pip install cryptography
