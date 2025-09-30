#!/usr/bin/env python3

import os
import json
import base64
import uuid
import re
import random
import string
from io import BytesIO
from typing import Optional

import customtkinter as ctk
from tkinter import ttk, messagebox
import tkinter as tk
import pyperclip

from cryptography.fernet import Fernet
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

# -------------------- Constants --------------------
FILEPATH = "passwords.json.enc"
AUTO_LOCK_DEFAULT_MINUTES = 5  # kept for reference only; we do not auto-lock, there is only a manual lock function 
CLIPBOARD_CLEAR_MS_DEFAULT = 30 * 1000  # not used (no timer)

# Appearance (you can change)
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte key using PBKDF2 and return a URL-safe base64-encoded key for Fernet.
    """
    key = PBKDF2(master_password.encode("utf-8"), salt, dkLen=32, count=100_000, hmac_hash_module=SHA256)
    return base64.urlsafe_b64encode(key)


def encrypt_json_file(filename: str, data, key: bytes, salt: bytes):
    """
    Encrypt and save `data` (JSON-serializable) to filename in the format: salt (16 bytes) + fernet_encrypted_payload
    """
    fernet = Fernet(key)
    payload = json.dumps(data).encode("utf-8")
    encrypted = fernet.encrypt(payload)
    with open(filename, "wb") as f:
        f.write(salt + encrypted)


def decrypt_json_file(filename: str, master_password: str):
    """
    Decrypt vault file and return (data, derived_key, salt).
    Raises exception on invalid password or corrupted file.
    """
    with open(filename, "rb") as f:
        file_data = f.read()
    if len(file_data) < 17:
        raise ValueError("Invalid vault file")
    salt = file_data[:16]
    encrypted = file_data[16:]
    key = derive_key(master_password, salt)
    fernet = Fernet(key)
    decrypted = fernet.decrypt(encrypted)  
    return json.loads(decrypted.decode("utf-8")), key, salt



def generate_strong_password(length=16):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choice(chars) for _ in range(length))


def password_strength(password: str) -> (float, str):
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if re.search(r'[a-z]', password) and re.search(r'[A-Z]', password):
        score += 1
    if re.search(r'\d', password):
        score += 1
    if re.search(r'[\W_]', password):
        score += 1
    progress = score / 5.0
    if score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Medium"
    else:
        label = "Strong"
    return progress, label



class AddEditWindow(ctk.CTkToplevel):
    def __init__(self, master: ctk.CTk, app_instance, entry_id: Optional[str] = None):
        super().__init__(master)
        self.app = app_instance
        self.entry_id = entry_id
        self.title("Edit Entry" if entry_id else "Add New Entry")
        self.geometry("420x460")
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()

        self.frame = ctk.CTkFrame(self, corner_radius=8)
        self.frame.pack(expand=True, fill="both", padx=16, pady=16)

        # Fields
        self.website_input = ctk.CTkEntry(self.frame, placeholder_text="Website (e.g. example.com)", width=360)
        self.website_input.pack(pady=(8, 6))

        self.username_input = ctk.CTkEntry(self.frame, placeholder_text="Username / Email", width=360)
        self.username_input.pack(pady=(6, 6))

        # Password with show/hide
        pwd_frame = ctk.CTkFrame(self.frame, fg_color="transparent")
        pwd_frame.pack(pady=(6, 6), fill="x")
        self.password_var = ctk.StringVar()
        self.password_input = ctk.CTkEntry(pwd_frame, textvariable=self.password_var, placeholder_text="Password", width=260, show="*")
        self.password_input.pack(side="left", padx=(0, 8))
        self.show_pwd_btn = ctk.CTkButton(pwd_frame, text="Show", width=70, command=self.toggle_password_show)
        self.show_pwd_btn.pack(side="left")

        # Password strength meter
        self.strength_label = ctk.CTkLabel(self.frame, text="")
        self.strength_label.pack(pady=(4, 2))
        self.strength_bar = ctk.CTkProgressBar(self.frame, width=320)
        self.strength_bar.pack(pady=(0, 10))
        self.password_input.bind("<KeyRelease>", lambda e: self.check_strength())

        # Notes
        ctk.CTkLabel(self.frame, text="Notes (optional)").pack(anchor="w", padx=8, pady=(8, 2))
        self.notes_box = ctk.CTkTextbox(self.frame, width=360, height=100)
        self.notes_box.pack(pady=(0, 8))

        # Buttons
        btn_frame = ctk.CTkFrame(self.frame, fg_color="transparent")
        btn_frame.pack(fill="x", pady=(6, 0))
        self.save_btn = ctk.CTkButton(btn_frame, text="Save", command=self.save, width=120)
        self.save_btn.pack(side="right", padx=(6, 0))
        self.generate_btn = ctk.CTkButton(btn_frame, text="Generate", command=self.generate_password)
        self.generate_btn.pack(side="right", padx=(6, 0))
        ctk.CTkButton(btn_frame, text="Cancel", command=self.close).pack(side="left")

        # If editing, populate fields
        if self.entry_id:
            entry = self.app.get_entry_by_id(self.entry_id)
            if entry:
                self.website_input.insert(0, entry.get("website", ""))
                self.username_input.insert(0, entry.get("username", ""))
                self.password_var.set(entry.get("password", ""))
                self.notes_box.insert("1.0", entry.get("notes", ""))
                self.check_strength()

    def toggle_password_show(self):
        if self.password_input.cget("show") == "":
            self.password_input.configure(show="*")
            self.show_pwd_btn.configure(text="Show")
        else:
            self.password_input.configure(show="")
            self.show_pwd_btn.configure(text="Hide")

    def check_strength(self):
        pwd = self.password_var.get()
        prog, label = password_strength(pwd)
        colors = {"Weak": "#e74c3c", "Medium": "#f39c12", "Strong": "#2ecc71"}
        self.strength_bar.set(prog)
        self.strength_label.configure(text=label)
        color = colors.get(label, "#3498db")
        try:
            self.strength_bar.configure(progress_color=color)
        except Exception:
            pass

    def generate_password(self):
        pwd = generate_strong_password(16)
        self.password_var.set(pwd)
        self.check_strength()

    def save(self):
        website = self.website_input.get().strip()
        username = self.username_input.get().strip()
        password = self.password_var.get().strip()
        notes = self.notes_box.get("1.0", "end").strip()

        if not (website and username and password):
            messagebox.showwarning("Missing fields", "Website, username and password are required.", parent=self)
            return

        if self.entry_id:
            # update existing
            entry = self.app.get_entry_by_id(self.entry_id)
            if not entry:
                messagebox.showerror("Not found", "Entry not found to update.", parent=self)
                return
            entry.update({
                "website": website,
                "username": username,
                "password": password,
                "notes": notes
            })
        else:
            new_entry = {
                "id": str(uuid.uuid4()),
                "website": website,
                "username": username,
                "password": password,
                "notes": notes
            }
            self.app.data.append(new_entry)

        # persist and refresh
        self.app.save_data()
        self.app.populate_treeview()
        self.app.show_toast("Saved successfully!", color="#27ae60")
        self.close()

    def close(self):
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()

class GenerateWindow(ctk.CTkToplevel):
    def __init__(self, master: ctk.CTk, callback_save):
        super().__init__(master)
        self.callback_save = callback_save
        self.title("Generate Password")
        self.geometry("420x300")
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()

        frame = ctk.CTkFrame(self)
        frame.pack(expand=True, fill="both", padx=16, pady=16)

        self.website_input = ctk.CTkEntry(frame, placeholder_text="Website", width=360)
        self.website_input.pack(pady=8)
        self.username_input = ctk.CTkEntry(frame, placeholder_text="Username", width=360)
        self.username_input.pack(pady=8)

        self.length_var = ctk.IntVar(value=16)
        length_frame = ctk.CTkFrame(frame, fg_color="transparent")
        length_frame.pack(pady=(6, 6), fill="x")
        ctk.CTkLabel(length_frame, text="Length").pack(side="left", padx=(6, 8))
        ctk.CTkEntry(length_frame, textvariable=self.length_var, width=80).pack(side="left")

        # Generated password and strength
        self.generated_var = ctk.StringVar(value=generate_strong_password(self.length_var.get()))
        gen_frame = ctk.CTkFrame(frame, fg_color="transparent")
        gen_frame.pack(pady=(8, 6), fill="x")
        self.generated_entry = ctk.CTkEntry(gen_frame, textvariable=self.generated_var, width=280, state="readonly")
        self.generated_entry.pack(side="left", padx=(0, 8))
        ctk.CTkButton(gen_frame, text="Regenerate", command=self.regenerate).pack(side="left")

        self.strength_label = ctk.CTkLabel(frame, text="")
        self.strength_label.pack(pady=(4, 2))
        self.strength_bar = ctk.CTkProgressBar(frame, width=320)
        self.strength_bar.pack(pady=(0, 10))

        # Buttons
        btn_frame = ctk.CTkFrame(frame, fg_color="transparent")
        btn_frame.pack(fill="x", pady=(6, 0))
        ctk.CTkButton(btn_frame, text="Copy", command=self.copy_password).pack(side="left", padx=(0, 6))
        ctk.CTkButton(btn_frame, text="Save to Vault", command=self.save_and_close).pack(side="right")

        # initialize strength
        self.update_strength()

    def regenerate(self):
        length = max(8, min(64, int(self.length_var.get())))
        pwd = generate_strong_password(length)
        self.generated_var.set(pwd)
        self.update_strength()

    def update_strength(self):
        prog, label = password_strength(self.generated_var.get())
        self.strength_bar.set(prog)
        self.strength_label.configure(text=label)
        try:
            colors = {"Weak": "#e74c3c", "Medium": "#f39c12", "Strong": "#2ecc71"}
            self.strength_bar.configure(progress_color=colors.get(label, "#3498db"))
        except Exception:
            pass

    def copy_password(self):
        pyperclip.copy(self.generated_var.get())
        messagebox.showinfo("Copied", "Password copied to clipboard.", parent=self)

    def save_and_close(self):
        website = self.website_input.get().strip()
        username = self.username_input.get().strip()
        pwd = self.generated_var.get().strip()
        if not (website and username and pwd):
            messagebox.showwarning("Missing fields", "Website, username and password required.", parent=self)
            return
        # callback to main app to save
        self.callback_save(website, username, pwd)
        self.destroy()


# -------------------- Main App --------------------
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Password Fortress")
        self.geometry("1000x680")
        self.minsize(900, 600)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # state
        self.data = []  # list of entries (new format)
        self.key = None
        self.salt = None
        self.current_frame = None

        # Check vault existence and show appropriate screen
        self._check_existing_vault()

    def _check_existing_vault(self):
        if os.path.exists(FILEPATH):
            self._create_login_screen(is_new=False)
        else:
            self._create_login_screen(is_new=True)

    # ---------- Login / Create ----------
    def _create_login_screen(self, is_new=False):
        # remove previous frame children
        for child in self.winfo_children():
            child.destroy()

        login_frame = ctk.CTkFrame(self, corner_radius=8)
        login_frame.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.65, relheight=0.7)
        self.current_frame = login_frame

        title = "Create Your Vault" if is_new else "Unlock Your Vault"
        ctk.CTkLabel(login_frame, text=title, font=("Segoe UI", 28, "bold")).pack(pady=(20, 8))

        password_entry = ctk.CTkEntry(login_frame, placeholder_text="Master Password", show="*", width=360)
        password_entry.pack(pady=10)
        password_entry.bind("<Return>", lambda e: create_or_unlock())

        confirm_entry = None
        if is_new:
            confirm_entry = ctk.CTkEntry(login_frame, placeholder_text="Confirm Password", show="*", width=360)
            confirm_entry.pack(pady=6)

        def create_or_unlock():
            pw = password_entry.get()
            if is_new:
                conf = confirm_entry.get() if confirm_entry else ""
                if not pw or pw != conf:
                    self.show_toast("Passwords empty or do not match.", color="#e74c3c")
                    return
                self.salt = os.urandom(16)
                self.key = derive_key(pw, self.salt)
                self.data = []
                self.save_data()
                self.show_toast("Vault created.", color="#27ae60")
                login_frame.destroy()
                self._create_main_app_view()
            else:
                try:
                    data, key, salt = decrypt_json_file(FILEPATH, pw)
                    self.key = key
                    self.salt = salt
                    self.data = self.migrate_data_if_needed(data)
                    login_frame.destroy()
                    self._create_main_app_view()
                except Exception:
                    self.show_toast("Incorrect master password.", color="#e74c3c")

        btn_text = "Create Vault" if is_new else "Unlock"
        ctk.CTkButton(login_frame, text=btn_text, command=create_or_unlock).pack(pady=20)
        ctk.CTkLabel(login_frame, text="Your vault is stored locally and encrypted with your master password.", wraplength=420).pack(pady=(8, 0))

    def migrate_data_if_needed(self, decrypted_data):
        """
        If old format (dict mapping website -> {username,password}), convert to new list-of-objects format.
        """
        if isinstance(decrypted_data, dict):
            new_data = []
            for website, creds in decrypted_data.items():
                new_data.append({
                    "id": str(uuid.uuid4()),
                    "website": website,
                    "username": creds.get("username", ""),
                    "password": creds.get("password", ""),
                    "notes": ""
                })
            return new_data
        # assume already new format (list)
        return decrypted_data

    # ---------- Main view ----------
    def _create_main_app_view(self):
        # wipe old children
        for child in self.winfo_children():
            child.destroy()

        main_frame = ctk.CTkFrame(self, corner_radius=0)
        main_frame.pack(fill="both", expand=True)
        self.current_frame = main_frame

        # grid layout: list (col0), details (col1)
        main_frame.grid_columnconfigure(0, weight=1)
        main_frame.grid_columnconfigure(1, weight=2)
        main_frame.grid_rowconfigure(0, weight=1)

        # ---------- Entries List ----------
        self.entries_frame = ctk.CTkFrame(main_frame)
        self.entries_frame.grid(row=0, column=0, sticky="nsew", padx=(8, 4), pady=8)
        self.entries_frame.grid_rowconfigure(1, weight=1)

        search_frame = ctk.CTkFrame(self.entries_frame, fg_color="transparent")
        search_frame.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 6))
        self.search_var = ctk.StringVar()
        search_entry = ctk.CTkEntry(search_frame, placeholder_text="Search...", textvariable=self.search_var, width=380)
        search_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        search_entry.bind("<KeyRelease>", lambda e: self.populate_treeview(search_query=self.search_var.get()))
        ctk.CTkButton(search_frame, text="Add", width=80, command=self.add_new_entry).pack(side="right")

        # Treeview
        self.tree_style = ttk.Style()
        self.tree_style.configure("Treeview", rowheight=26, font=("Segoe UI", 11))
        self.tree = ttk.Treeview(self.entries_frame, columns=("Website", "Username"), show="headings", selectmode="browse")
        self.tree.heading("Website", text="Website")
        self.tree.heading("Username", text="Username")
        self.tree.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.tree.bind("<<TreeviewSelect>>", self.display_entry_details)

        # scrollbar
        tv_scroll = ttk.Scrollbar(self.entries_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tv_scroll.set)
        tv_scroll.grid(row=1, column=1, sticky="ns", pady=(0, 8))

        # ---------- Details / Actions ----------
        right_frame = ctk.CTkFrame(main_frame, corner_radius=0)
        right_frame.grid(row=0, column=1, sticky="nsew", padx=(4, 8), pady=8)
        right_frame.grid_rowconfigure(1, weight=1)

        # Top action buttons (left aligned)
        # Top action buttons (vertical stack)
        actions_frame = ctk.CTkFrame(right_frame, fg_color="transparent")
        actions_frame.grid(row=0, column=0, sticky="ns", padx=10, pady=(8, 6))

        ctk.CTkButton(
            actions_frame, text="Generate", command=self.open_generate_window
        ).pack(fill="x", pady=4)

        ctk.CTkButton(
            actions_frame, text="Edit Selected", command=self.edit_selected
        ).pack(fill="x", pady=4)

        ctk.CTkButton(
            actions_frame, text="Delete Selected", command=self.delete_selected,
            fg_color="#c0392b", hover_color="#e74c3c"
        ).pack(fill="x", pady=4)

        ctk.CTkButton(
            actions_frame, text="Lock", command=self.lock_vault,
            fg_color="#34495e"
        ).pack(fill="x", pady=4)

        # details pane
        self.details_frame = ctk.CTkFrame(right_frame)
        self.details_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 8))

        self.populate_treeview()

    # ---------- Treeview population ----------
    def populate_treeview(self, search_query: Optional[str] = None):
        # clear tree
        for item in self.tree.get_children():
            self.tree.delete(item)

        filtered = self.data
        if search_query:
            q = search_query.lower()
            filtered = [e for e in filtered if q in e.get("website", "").lower() or q in e.get("username", "").lower() or q in e.get("notes", "").lower()]

        # sort and insert
        filtered_sorted = sorted(filtered, key=lambda e: e.get("website", "").lower())
        for entry in filtered_sorted:
            self.tree.insert("", "end", iid=entry["id"], values=(entry["website"], entry["username"]))

    # ---------- selection & details ----------
    def get_selected_id(self) -> Optional[str]:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def get_entry_by_id(self, entry_id: str):
        for e in self.data:
            if e.get("id") == entry_id:
                return e
        return None

    def display_entry_details(self, event=None):
        for w in self.details_frame.winfo_children():
            w.destroy()

        selected = self.get_selected_id()
        if not selected:
            ctk.CTkLabel(self.details_frame, text="Select an entry to view details.", font=("Segoe UI", 14)).pack(pady=20)
            return
        entry = self.get_entry_by_id(selected)
        if not entry:
            ctk.CTkLabel(self.details_frame, text="Entry not found.", font=("Segoe UI", 14)).pack(pady=20)
            return

        # top: website title
        top_frame = ctk.CTkFrame(self.details_frame, fg_color="transparent")
        top_frame.pack(fill="x", padx=12, pady=(12, 8))
        ctk.CTkLabel(top_frame, text=entry.get("website", ""), font=("Segoe UI", 20, "bold")).pack(side="left", anchor="w")

        # create a content frame: left=fields, right=vertical buttons
        content_frame = ctk.CTkFrame(self.details_frame, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=12, pady=(6, 6))

        left = ctk.CTkFrame(content_frame, fg_color="transparent")
        left.pack(side="left", fill="both", expand=True)

        right = ctk.CTkFrame(content_frame, fg_color="transparent")
        right.pack(side="right", fill="y", padx=(8, 0))

        # username
        ctk.CTkLabel(left, text="Username:", anchor="w").pack(anchor="w", pady=(6, 2))
        ctk.CTkEntry(left, width=400, textvariable=ctk.StringVar(value=entry.get("username")), state="readonly").pack(fill="x", pady=(0, 6))
        ctk.CTkButton(left, text="Copy Username", command=lambda: self.copy_text_to_clipboard(entry.get("username"))).pack(anchor="w", pady=(0, 8))

        # password (masked by default)
        ctk.CTkLabel(left, text="Password:", anchor="w").pack(anchor="w", pady=(6, 2))
        pass_var = ctk.StringVar(value="*" * len(entry.get("password", "")))
        pass_entry = ctk.CTkEntry(left, textvariable=pass_var, width=400, state="readonly")
        pass_entry.pack(fill="x", pady=(0, 6))

        def toggle_pw():
            if pass_var.get().startswith("*"):
                pass_var.set(entry.get("password", ""))
                show_btn.configure(text="Hide")
            else:
                pass_var.set("*" * len(entry.get("password", "")))
                show_btn.configure(text="Show")

        show_btn = ctk.CTkButton(left, text="Show", width=80, command=toggle_pw)
        show_btn.pack(anchor="w", pady=(0, 6))
        ctk.CTkButton(left, text="Copy Password", command=lambda: self.copy_text_to_clipboard(entry.get("password"))).pack(anchor="w", pady=(0, 8))

        # notes
        ctk.CTkLabel(left, text="Notes", font=("Segoe UI", 14)).pack(anchor="w", pady=(12, 6))
        notes_box = ctk.CTkTextbox(left, height=160)
        notes_box.insert("1.0", entry.get("notes", ""))
        notes_box.configure(state="disabled")
        notes_box.pack(fill="both", pady=(0, 8), expand=True)

        # Right vertical stack of action buttons (aligned and clearly visible)
        ctk.CTkButton(right, text="Edit", width=140, command=lambda: self.add_edit_password(entry_id=entry.get("id"))).pack(pady=(6, 6))
        ctk.CTkButton(right, text="Delete", width=140, fg_color="#c0392b", hover_color="#e74c3c", command=self.delete_selected).pack(pady=(6, 6))
        ctk.CTkButton(right, text="Generate New", width=140, command=self.open_generate_window).pack(pady=(6, 6))
        ctk.CTkButton(right, text="Lock Vault", width=140, fg_color="#34495e", command=self.lock_vault).pack(pady=(6, 6))

    # ---------- actions ----------
    def copy_text_to_clipboard(self, text: str):
        pyperclip.copy(text)
        # no clipboard clear timer in this simplified version
        self.show_toast("Copied to clipboard", color="#3498db")

    def add_new_entry(self):
        AddEditWindow(self, self)

    def add_edit_password(self, entry_id: Optional[str] = None):
        AddEditWindow(self, self, entry_id)

    def open_generate_window(self):
        def callback_save(website, username, pwd):
            new_entry = {
                "id": str(uuid.uuid4()),
                "website": website,
                "username": username,
                "password": pwd,
                "notes": ""
            }
            self.data.append(new_entry)
            self.save_data()
            self.populate_treeview()
            self.show_toast("Generated and saved!", color="#27ae60")

        GenerateWindow(self, callback_save)

    def edit_selected(self):
        sel = self.get_selected_id()
        if not sel:
            self.show_toast("Select an entry to edit.", color="#f39c12")
            return
        AddEditWindow(self, self, entry_id=sel)

    def delete_selected(self):
        sel = self.get_selected_id()
        if not sel:
            self.show_toast("Select an entry to delete.", color="#f39c12")
            return
        entry = self.get_entry_by_id(sel)
        if not entry:
            self.show_toast("Entry not found.", color="#f39c12")
            return
        if messagebox.askyesno("Confirm Delete", f"Delete entry for {entry.get('website')}?"):
            self.data = [e for e in self.data if e.get("id") != sel]
            self.save_data()
            self.populate_treeview()
            self.show_toast("Deleted.", color="#e74c3c")

    # ---------- persistence ----------
    def save_data(self):
        if not (self.key and self.salt):
            # can't save if not unlocked (or newly created)
            return
        try:
            encrypt_json_file(FILEPATH, self.data, self.key, self.salt)
        except Exception as e:
            print("Save error:", e)

    # ---------- Toast ----------
    def show_toast(self, message: str, color: str = "#3498db"):
        try:
            # simple toast: transient small frame at bottom-right of app
            toast = ctk.CTkToplevel(self)
            toast.overrideredirect(True)
            toast.geometry("+%d+%d" % (self.winfo_x() + 30, self.winfo_y() + self.winfo_height() - 120))
            frame = ctk.CTkFrame(toast, corner_radius=8, fg_color=color)
            frame.pack()
            ctk.CTkLabel(frame, text=message, font=("Segoe UI", 11, "bold")).pack(padx=12, pady=8)
            toast.after(1500, toast.destroy)
        except Exception:
            try:
                messagebox.showinfo("Info", message)
            except Exception:
                pass

    # ---------- Lock ----------
    def lock_vault(self):
        """
        Manual lock:
         - clear sensitive memory (data, keys)
         - destroy UI and return to login screen
        """
        # Clear sensitive in-memory values
        self.data = []
        self.key, self.salt = None, None
        # Destroy UI and recreate login screen
        for child in self.winfo_children():
            try:
                child.destroy()
            except Exception:
                pass
        self.show_toast("Vault locked.", color="#34495e")
        self._create_login_screen(is_new=not os.path.exists(FILEPATH))

    # ---------- housekeeping ----------
    def get_selected_entry_for_debug(self):
        return self.get_selected_id()

    def on_close(self):
        # attempt to clear clipboard & close
        try:
            pyperclip.copy("")
        except Exception:
            pass
        self.destroy()


# -------------------- Run --------------------
if __name__ == "__main__":
    # Ensure ttk is imported (already used)
    try:
        from tkinter import ttk  # ensure ttk imported
    except Exception:
        pass

    app = App()
    app.mainloop()
