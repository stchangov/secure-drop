import base64
import json
import os
import random
import re
import socket
import threading
import time

import bcrypt
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15

DATA_DIR = "/app/data"
USERS_FILE = os.path.join(DATA_DIR, "users.json")
CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
RECEIVED_DIR = os.path.join(DATA_DIR, "received")


online_contacts = []
session = {}
sequence_number = random.randint(0, 2**32)
seen_sequence_numbers = set()


def load_private_key():
    key_dir = DATA_DIR
    with open(os.path.join(key_dir, "private_key.pem"), "rb") as file:
        return RSA.import_key(file.read())


def load_public_key():
    with open(USERS_FILE, "r") as file:
        data = json.load(file)
        return RSA.import_key(data["Public Key"])


def recv_all(conn):
    """Reads until the sender closes the connection, since TCP may split data."""
    chunks = []
    while chunk := conn.recv(65536):
        chunks.append(chunk)
    return b"".join(chunks)


def tcp_listen():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", 5001))
    sock.listen(5)

    while True:
        conn, addr = sock.accept()
        data = conn.recv(1024)

        message = json.loads(data.decode())
        name = message["name"]
        email = message["email"]
        # Keep only the base name so a sender can't write outside RECEIVED_DIR
        file_name = os.path.basename(message["filename"])
        if file_name in ("", ".", ".."):
            print("\nInvalid filename. Transfer rejected.")
            conn.close()
            continue

        answer = input(
            f"\nContact '{name} <{email}>' is sending a file. Accept (y/n)? "
        )

        if answer == "n":
            response = {"accepted": False}
        else:
            response = {"accepted": True}

        conn.send(json.dumps(response).encode())

        if answer == "n":
            conn.close()
            continue

        os.makedirs(RECEIVED_DIR, exist_ok=True)
        file_path = os.path.join(RECEIVED_DIR, file_name)

        # Receive encrypted packet
        try:
            packet = json.loads(recv_all(conn).decode())
        except (ValueError, OSError):
            print("\nIncomplete transfer. File was not saved.")
            conn.close()
            continue

        # Check sequence number for replay attack prevention
        seq_num = packet["sequence_number"]
        if seq_num in seen_sequence_numbers:
            print("\nReplay attack detected. Rejecting transfer.")
            conn.close()
            continue
        seen_sequence_numbers.add(seq_num)

        # Decrypt session key with our RSA private key
        private_key = load_private_key()
        rsa_cipher = PKCS1_OAEP.new(private_key)
        session_key = rsa_cipher.decrypt(
            base64.b64decode(packet["encrypted_session_key"])
        )

        # Decrypt from base64 back to raw bytes
        nonce = base64.b64decode(packet["nonce"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        tag = base64.b64decode(packet["tag"])

        # Decrypt file with AES-GCM
        cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)

        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError:
            print("\nFile integrity check failed. Transfer rejected.")
            conn.close()
            continue

        with open(file_path, "wb") as f:
            f.write(plaintext)

        conn.close()
        print("\nFile has been received successfully.")


def listen():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", 5000))

    while True:
        if os.path.exists(CONTACTS_FILE):
            data, addr = sock.recvfrom(1024)
            json_str = data.decode()

            try:
                message = json.loads(json_str)
                email_address = message["email"]
                msg_type = message["msg_type"]
            except (KeyError, Exception):
                continue

            if msg_type == "broadcast":
                try:
                    public_key = message["public_key"]
                    signature = base64.b64decode(message["signature"])
                except (KeyError, Exception):
                    continue

                message_to_verify = {
                    "email": email_address,
                    "public_key": public_key,
                    "msg_type": msg_type,
                }

                message_bytes = json.dumps(message_to_verify).encode()
                hash_obj = SHA256.new(message_bytes)

                try:
                    sender_public_key = RSA.import_key(public_key)
                    pkcs1_15.new(sender_public_key).verify(hash_obj, signature)
                except (ValueError, TypeError):
                    continue

            try:
                contacts = decrypt_contacts()
            except Exception:
                continue

            if email_address in contacts and msg_type == "broadcast":
                with open(USERS_FILE, "r") as users_file:
                    users = json.load(users_file)
                    user_email = users["Email Address"]

                    check_info = {"email": user_email, "msg_type": "contact_check"}
                    check_message = json.dumps(check_info).encode()

                    sender_addr = (addr[0], 5000)
                    sock.sendto(check_message, sender_addr)
            elif email_address in contacts and msg_type == "contact_check":
                with open(USERS_FILE, "r") as users_file:
                    users = json.load(users_file)
                    user_email = users["Email Address"]

                    confirmation = {
                        "email": user_email,
                        "msg_type": "contact_confirmed",
                    }

                    confirmation_msg = json.dumps(confirmation).encode()

                    sender_addr = (addr[0], 5000)
                    sock.sendto(confirmation_msg, sender_addr)
            elif msg_type == "contact_confirmed":
                if not any(
                    contact["email"] == email_address for contact in online_contacts
                ):
                    online_contacts.append(
                        {
                            "email": email_address,
                            "ip": addr[0],
                            "public_key": public_key,
                        }
                    )


def broadcast():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    with open(USERS_FILE, "r") as file:
        data = json.load(file)
        email_address = data["Email Address"]
        public_key = data["Public Key"]

    private_key = load_private_key()

    client_info = {
        "email": email_address,
        "public_key": public_key,
        "msg_type": "broadcast",
    }

    message = json.dumps(client_info).encode()
    hash_obj = SHA256.new(message)
    signature = pkcs1_15.new(private_key).sign(hash_obj)
    client_info["signature"] = base64.b64encode(signature).decode()
    message = json.dumps(client_info).encode()

    BROADCAST_ADDR = ("255.255.255.255", 5000)

    while True:
        sock.sendto(message, BROADCAST_ADDR)
        time.sleep(3)


def validate_email(email: str):
    """Validates email format and length to prevent malformed input from being stored."""
    if len(email) > 254:
        return None
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    if re.match(pattern, email):
        return email
    return None


def encrypt_contacts(data):
    plaintext = json.dumps(data).encode()

    nonce = get_random_bytes(16)

    cipher = AES.new(session["key"], AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    with open(CONTACTS_FILE, "w") as file:
        json.dump(
            {
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "tag": base64.b64encode(tag).decode(),
            },
            file,
            indent=4,
        )


def decrypt_contacts():
    with open(CONTACTS_FILE, "r") as file:
        data = json.load(file)
        nonce = base64.b64decode(data["nonce"])
        ciphertext = base64.b64decode(data["ciphertext"])
        tag = base64.b64decode(data["tag"])

    cipher = AES.new(session["key"], AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return json.loads(plaintext.decode())


def add_contact():
    full_name = input("Enter Full Name: ")
    if len(full_name) > 50 or len(full_name) == 0:
        print("Name must be between 1 and 50 characters.")
        return

    user_email_input = input("Enter Email Address: ")
    email_address = validate_email(user_email_input)
    if not email_address:
        print("Invalid email address.")
        return

    contacts = {}
    if os.path.exists(CONTACTS_FILE):
        try:
            contacts = decrypt_contacts()
        except Exception:
            pass

    contacts[email_address] = {"Name": full_name}
    encrypt_contacts(contacts)


def show_help():
    print('"add" -> Add a new contact')
    print('"list" -> List all online contacts')
    print('"send" -> Transfer file to contact')
    print('"exit" -> Exit SecureDrop')


def list_contacts():
    print("The following contacts are online:")

    contacts = decrypt_contacts()
    for contact in online_contacts:
        if contact["email"] in contacts:
            email = contact["email"]
            name = contacts[email]["Name"]
            print(f"* {name} <{email}>")


def send_file(recipient_email, file_path):
    recipient_ip = None
    recipient_public_key = None

    for contact in online_contacts:
        if contact["email"] == recipient_email:
            recipient_ip = contact["ip"]
            recipient_public_key = RSA.import_key(contact["public_key"])
            break

    if recipient_ip is None:
        print("Contact not found or not online.")
        return

    if not os.path.exists(file_path):
        print("File not found.")
        return

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    sock.connect((recipient_ip, 5001))

    # Build request message
    with open(USERS_FILE, "r") as file:
        user_info = json.load(file)
        name = user_info["Name"]
        email = user_info["Email Address"]

    request = {
        "name": name,
        "email": email,
        "filename": os.path.basename(file_path),
        "msg_type": "file_request",
    }

    sock.send(json.dumps(request).encode())

    # Receive response from server
    response = json.loads(sock.recv(1024).decode())

    if not response["accepted"]:
        print("Contact has declined the transfer request.")
        sock.close()
        return

    # Generate random AES session key
    session_key = get_random_bytes(32)

    # Encrypt file with AES session key
    with open(file_path, "rb") as file:
        plaintext = file.read()

    nonce = get_random_bytes(16)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # Encrypt session key with recipient's RSA public key
    rsa_cipher = PKCS1_OAEP.new(recipient_public_key)
    encrypted_session_key = rsa_cipher.encrypt(session_key)

    # Increment sequence number for replay attack prevention
    global sequence_number
    sequence_number += 1

    packet = {
        "encrypted_session_key": base64.b64encode(encrypted_session_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
        "sequence_number": sequence_number,
    }

    sock.sendall(json.dumps(packet).encode())
    sock.close()
    print("File has been successfully transferred.")


def launch_shell():
    while True:
        command = input("secure_drop> ")
        if command == "add":
            add_contact()
        elif command == "list":
            list_contacts()
        elif command.startswith("send"):
            parts = command.split()
            send_file(parts[1], parts[2])
        elif command == "help":
            show_help()
        elif command == "exit":
            break
        else:
            print("Unknown command.")


def verify_password(password, stored_hash) -> bool:
    passwords_match = bcrypt.checkpw(password.encode(), stored_hash.encode())
    return passwords_match


def user_login():
    email_address = input("Enter Email Address: ")
    password = input("Enter Password: ")

    with open(USERS_FILE, "r") as file:
        data = json.load(file)
        stored_hash = data["Password"]
        passwords_match = verify_password(password, stored_hash)
        stored_address = data["Email Address"]
        stored_salt = data["Salt"]

    MAX_ATTEMPTS = 3
    attempts = 0

    while stored_address != email_address or not passwords_match:
        print("Email and Password Combination Invalid.")
        print()
        attempts += 1
        if attempts >= MAX_ATTEMPTS:
            print("Too many failed attempts. Exiting.")
            exit()
        email_address = input("Enter Email Address: ")
        password = input("Enter Password: ")
        passwords_match = verify_password(password, stored_hash)

    salt = base64.b64decode(stored_salt)
    session["key"] = PBKDF2(
        password.encode(),
        salt,
        dkLen=32,
        count=100000,
        hmac_hash_module=SHA256,
    )

    print("Welcome to SecureDrop.")
    print('Type "help" For Commands.')


def register_user():
    full_name = input("Enter Full Name: ")
    if len(full_name) > 50 or len(full_name) == 0:
        print("Name must be between 1 and 50 characters.")
        return

    user_email_input = input("Enter Email Address: ")
    email_address = validate_email(user_email_input)
    if not email_address:
        print("Invalid email address.")
        return

    password1 = input("Enter Password: ")
    while len(password1) < 8 or len(password1) > 128:
        print("Password must be between 8 and 128 characters.")
        password1 = input("Enter Password: ")

    password2 = input("Re-enter Password: ")

    while password1 != password2:
        print("Passwords do not match. Try again.")
        password2 = input("Re-enter Password: ")

    print()
    print("Passwords Match.")

    # Hash the password before storing
    hashed_pw = bcrypt.hashpw(password1.encode(), bcrypt.gensalt())

    # PBKDF2 salt - for deriving contacts.json encryption key
    salt = get_random_bytes(16)
    salt_str = base64.b64encode(salt).decode()

    key_dir = DATA_DIR
    os.makedirs(key_dir, exist_ok=True)

    # Generate RSA key pair for mutual authentication
    private_key = RSA.generate(2048)
    public_key = private_key.publickey()

    # Export keys to PEM format for file storage
    private_key_pem = private_key.export_key("PEM")
    public_key_pem = public_key.export_key("PEM")

    # Store private key
    with open(os.path.join(key_dir, "private_key.pem"), "wb") as file:
        file.write(private_key_pem)
    # Store public key
    with open(os.path.join(key_dir, "public_key.pem"), "wb") as file:
        file.write(public_key_pem)

    user_info = {
        "Name": full_name,
        "Email Address": email_address,
        "Password": hashed_pw.decode(),
        "Public Key": public_key_pem.decode(),
        "Salt": salt_str,
    }

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(USERS_FILE, "w") as file:
        json.dump(user_info, file, indent=4)


def user_setup():
    answer = input("Do you want to register a new user (y/n)? ")
    if not answer or answer.lower() == "n":
        return

    register_user()
    print("User Registered.")


def main():
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, "r") as file:
            data = json.load(file)
            if not data.get("Email Address"):
                print("No users are registered with this client.")
                user_setup()
                print("Exiting SecureDrop")
            else:
                user_login()
                broadcast_thread = threading.Thread(target=broadcast, daemon=True)
                broadcast_thread.start()
                listen_thread = threading.Thread(target=listen, daemon=True)
                listen_thread.start()
                tcp_thread = threading.Thread(target=tcp_listen, daemon=True)
                tcp_thread.start()
                launch_shell()

    else:
        print("No users are registered with this client.")
        user_setup()
        print("Exiting SecureDrop")


if __name__ == "__main__":
    main()
