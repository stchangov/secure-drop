# SecureDrop

A command-line, peer-to-peer encrypted file transfer tool written in Python. Users on the same local network discover each other automatically and exchange encrypted files without a central server.

> **Note:** SecureDrop is an educational project built for a computer security course. It has not been audited, so don't rely on it to protect sensitive data. See [Known Limitations](#known-limitations).

## Table of Contents

- [Features](#features)
- [Getting Started](#getting-started)
- [Usage](#usage)
- [How It Works](#how-it-works)
- [Security Design](#security-design)
- [Known Limitations](#known-limitations)
- [Project Structure](#project-structure)

## Features

- **Peer discovery:** clients announce themselves on the LAN every 3 seconds over UDP broadcast
- **Mutual contacts:** a peer appears online only when both users have added each other
- **Encrypted transfers:** each file is encrypted with AES-256-GCM under a fresh session key, which is wrapped with the recipient's RSA public key
- **Integrity checks:** files that fail authentication are rejected before being written to disk
- **Encrypted contact list:** contacts are encrypted at rest with a key derived from the user's password
- **Password protection:** passwords are hashed with bcrypt, and the program exits after 3 failed logins

## Getting Started

### Prerequisites

- Docker, or Python 3 on a system where you can create `/app/data`
- Two or more clients on the same network, with UDP port 5000 and TCP port 5001 available

SecureDrop stores its data in `/app/data`. That path can't normally be created on macOS, so use Docker there.

### Clone the repository

```bash
git clone https://github.com/stchangov/secure-drop.git
cd secure-drop
```

### Run with Docker

The repository has no Dockerfile, but the stock Python image works. To try it on one machine, create a network and start two clients in separate terminals, each with its own data volume:

```bash
docker network create securedrop

# Terminal 1
docker run -it --rm --network securedrop \
  -v "$PWD":/src -w /src -v alice-data:/app/data \
  python:3.12 sh -c "pip install -q -r requirements.txt && python secure_drop.py"

# Terminal 2
docker run -it --rm --network securedrop \
  -v "$PWD":/src -w /src -v bob-data:/app/data \
  python:3.12 sh -c "pip install -q -r requirements.txt && python secure_drop.py"
```

### Run with Python (Linux)

```bash
sudo mkdir -p /app/data
sudo chown "$USER" /app/data

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python secure_drop.py
```

## Usage

1. **Register.** The first run prompts you to create a user, then exits.
2. **Log in.** Run the program again and enter your email and password.
3. **Add contacts.** Both users must `add` each other before either appears online.
4. **Send a file.** The recipient is asked to accept or decline it.

| Command | Description |
|---|---|
| `add` | Add a contact by name and email |
| `list` | List contacts that are online |
| `send <email> <filepath>` | Send a file to an online contact |
| `help` | Show available commands |
| `exit` | Exit SecureDrop |

Example:

```text
secure_drop> list
The following contacts are online:
* Bob <bob@example.com>
secure_drop> send bob@example.com notes.txt
File has been successfully transferred.
```

Accepted files are saved to `/app/data/received/`.

## How It Works

```text
Sender                                   Recipient
  |                                          |
  |            Discovery (UDP 5000)          |
  | <------- signed broadcast -------------- |
  | -------- contact_check ----------------> |
  | <------- contact_confirmed ------------- |
  |                                          |
  |            Transfer (TCP 5001)           |
  | -------- file request -----------------> |
  | <------- accept / decline -------------- |
  | -------- wrapped key + encrypted file -> |
  |                                          |
```

Both clients run discovery at the same time, so each learns the other's address and public key.

## Security Design

| Purpose | Mechanism |
|---|---|
| Password storage | bcrypt |
| Contact list encryption | AES-256-GCM, key from PBKDF2-HMAC-SHA256 (100,000 iterations) |
| User key pair | RSA-2048, generated at registration |
| Broadcast signing | RSA PKCS#1 v1.5 with SHA-256 |
| File encryption | AES-256-GCM with a random key per transfer |
| Session key exchange | RSA-OAEP |
| Replay detection | Sequence numbers tracked in memory while the program runs |

## Known Limitations

- **Peer identity is not verified.** Public keys are self-signed and not pinned to contacts, and the `contact_check` and `contact_confirmed` messages are unsigned. An attacker on the network could impersonate a contact.
- **The private key is stored unencrypted** in `/app/data/private_key.pem`.
- **Files are held in memory.** Each file is encrypted, sent, and decrypted in one piece, so very large files may exhaust available memory.
- **Existing files are overwritten.** A received file replaces any file of the same name in `received/`.
- **Replay detection is limited.** Sequence numbers are not authenticated and are forgotten on restart.
- **File paths can't contain spaces** in the `send` command.

## Project Structure

```text
secure-drop/
├── secure_drop.py      # Application code
├── requirements.txt    # Python dependencies
└── README.md
```

Files created at runtime:

```text
/app/data/
├── users.json          # User profile, password hash, and public key
├── private_key.pem     # RSA private key
├── public_key.pem      # RSA public key
├── contacts.json       # Encrypted contact list
└── received/           # Received files
```

### Dependencies

- [PyCryptodome](https://www.pycryptodome.org/): RSA, AES-GCM, PBKDF2, and SHA-256
- [bcrypt](https://github.com/pyca/bcrypt): password hashing
