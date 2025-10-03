# Password Fortress 🔐

**Password Fortress** is a local, encrypted password manager built with Python and `customtkinter`. It securely stores your credentials in an encrypted vault and allows you to generate, copy, and manage passwords easily.

---

## Features

- Create and unlock a **local encrypted vault**.
- Add, edit, and delete credentials for websites.
- **Generate strong passwords** with customizable length.
- **Password strength meter** with visual progress.
- Copy username and password to clipboard with a single click.
- Optional notes for each entry.
- Manual vault lock to clear sensitive data from memory.
- Cross-platform GUI using `customtkinter`.

---

## Installation

1. Clone the repository:

```bash
git clone https://github.com/yourusername/password-fortress.git
cd password-fortress
```
2.Install required dependencies via pip:
```bash
pip install customtkinter pyperclip cryptography pycryptodome
```

3.Run the application:

```bash
python app.py
```

## Usage

### First-time setup
- When you run the app for the first time, you'll be prompted to create a **Master Password**.
- This password encrypts all your vault data locally.

### Unlock Vault
- Enter your master password to unlock your stored credentials.

### Adding Entries
- Click **Add** or **Generate** to create new password entries.
- Fill in **Website**, **Username**, and **Password** (or generate a strong password).
- Optionally, add **notes**.

### Editing and Deleting
- Select an entry from the list, then click **Edit Selected** or **Delete Selected**.

### Vault Locking
- Click **Lock Vault** to clear all sensitive data from memory and return to the login screen.

### Clipboard
- Copy passwords or usernames to clipboard with the corresponding button.
- No auto-clear timer is implemented; clear manually if needed.

---

## Security Notes
- Vault data is stored locally in `passwords.json.enc` encrypted with **Fernet (AES-128 in CBC mode with HMAC)**.
- **Master password is never stored**—losing it means losing access to the vault.
- No cloud synchronization; all data remains on your machine.
