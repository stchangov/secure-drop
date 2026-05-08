# SecureDrop

A command-line peer-to-peer encrypted file transfer tool built in Python. Users on the same local network can discover each other, authenticate mutually, and exchange files with end-to-end encryption — no server required.

---

## Features

- **Peer discovery over UDP broadcast** — nodes automatically announce their presence on the LAN every 3 seconds
- **Mutual authentication** — broadcast messages are RSA-signed and verified before any contact is recognized as online
- **Hybrid encryption for file transfer** — files are encrypted with AES-256-GCM; the session key is wrapped with the recipient's RSA-2048 public key (PKCS1-OAEP)
- **Replay attack prevention** — each transfer packet carries an incrementing sequence number; duplicates are rejected
- **Encrypted contact storage** — the local contacts list is stored as AES-256-GCM ciphertext, with the key derived from the user's password via PBKDF2-SHA256
- **Secure user accounts** — passwords are hashed with bcrypt; login is rate-limited to 3 attempts before the process exits
- **File integrity verification** — AES-GCM authentication tags are validated on receipt; tampered files are rejected before writing to disk

---

## How It Works

```
[Sender]                             [Recipient]
   |                                      |
   |-- UDP broadcast (RSA-signed) ------> |
   |<-- contact_check -------------------|
   |-- contact_confirmed --------------> |
   |                                      |
   |-- TCP connect (port 5001) ---------> |
   |-- file request (name, email, file) ->|
   |<-- accept/reject ------------------- |
   |                                      |
   |-- AES-GCM encrypted packet --------> |
   |   (session key wrapped in RSA)       |
   |                                      |
                                   [file saved to /app/data/received/]
```

---

## Security Design

| Layer | Mechanism |
|---|---|
| Password storage | bcrypt |
| Contact encryption | AES-256-GCM, key via PBKDF2-SHA256 (100,000 iterations) |
| Peer identity | RSA-2048 key pair, generated at registration |
| Broadcast authentication | RSA-SHA256 digital signature |
| File encryption | AES-256-GCM with random session key per transfer |
| Session key exchange | RSA-2048 PKCS1-OAEP |
| Replay attack prevention | Per-session sequence numbers |

---

## Usage

```bash
pip install -r requirements.txt
python secure_drop.py
```

On first run, you will be prompted to register a user. After login, the following shell commands are available:

```
secure_drop> add    # Add a contact by name and email
secure_drop> list   # Show currently online contacts
secure_drop> send <email> <filepath>   # Send a file to an online contact
secure_drop> help   # Show available commands
secure_drop> exit   # Exit SecureDrop
```

---

## Tech Stack

- **Python 3**
- `pycryptodome` — RSA, AES-GCM, PBKDF2, SHA256, signatures
- `bcrypt` — password hashing
- `socket` / `threading` — concurrent UDP broadcast, UDP listener, and TCP file server

---

## Project Structure

```
secure-drop/
├── secure_drop.py      # All application logic
├── requirements.txt    # Dependencies
└── /app/data/          # Runtime data (created on first run)
    ├── users.json          # User profile and public key
    ├── private_key.pem     # RSA private key
    ├── contacts.json       # AES-encrypted contact list
    └── received/           # Incoming files saved here
```
