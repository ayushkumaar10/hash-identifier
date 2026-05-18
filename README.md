# Hash Identifier

A Python-based hash fingerprinting utility for identifying cryptographic hash formats through:
- prefix analysis
- hex-length analysis
- structure detection
- intelligent heuristics

Built with Python and Rich terminal rendering.

---

# Features

## Hash Detection
- bcrypt variants
- Argon2 variants
- Unix crypt hashes
- Apache MD5
- phpass
- Kerberos hashes
- Django PBKDF2
- SHA family
- NTLM / MD4 / MD5
- Whirlpool
- BLAKE2
- RIPEMD

## Smart Detection
- JWT token detection
- Base64 blob detection

## UI
- Rich terminal tables
- Confidence ranking
- Colored CLI output
- ASCII banner

---

# Installation

## Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/hash-identifier.git
cd hash-identifier
```

## Create Virtual Environment

### Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows

```powershell
python -m venv .venv
.venv\Scripts\activate
```

## Install Dependencies

```bash
pip install rich
```

---

# Usage

## Basic Usage

```bash
python hash_identifier.py HASH
```

Example:

```bash
python hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99
```

---

# Example Output

```text
██╗  ██╗ █████╗ ███████╗██╗  ██╗    ██╗██████╗ ███████╗███╗   ██╗████████╗██╗███████╗██╗███████╗██████╗
██║  ██║██╔══██╗██╔════╝██║  ██║    ██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝██║██╔════╝██║██╔════╝██╔══██╗
███████║███████║███████╗███████║    ██║██║  ██║█████╗  ██╔██╗ ██║   ██║   ██║█████╗  ██║█████╗  ██████╔╝
██╔══██║██╔══██║╚════██║██╔══██║    ██║██║  ██║██╔══╝  ██║╚██╗██║   ██║   ██║██╔══╝  ██║██╔══╝  ██╔══██╗
██║  ██║██║  ██║███████║██║  ██║    ██║██████╔╝███████╗██║ ╚████║   ██║   ██║██║     ██║███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝     ╚═╝╚══════╝╚═╝  ╚═╝

Candidates for:
5f4dcc3b5aa765d61d8327deb882cf99

algorithm   confidence   reason
MD5         medium       32 hex chars
NTLM        low          32 hex chars
MD4         low          32 hex chars
```

# Architecture

The project follows a clean layered architecture:

```text
CLI Layer
    ↓
Brain Layer
    ↓
Data Layer
```

## CLI Layer
Handles:
- terminal interaction
- argument parsing
- rich table rendering

## Brain Layer
Handles:
- detection logic
- hash analysis
- heuristics

## Data Layer
Stores:
- prefix rules
- length mappings
- charsets

---

# Technologies Used

- Python 3
- Rich
- argparse
- dataclasses

---

# Future Improvements

- NetNTLMv2 detection
- MySQL5 detection
- Generic PHC parsing
- JSON output mode
- File input support
- Hashcat mode mapping
- Unit tests with pytest

---

# Disclaimer

This project is intended for:
- educational purposes
- cybersecurity learning
- defensive security research
- authorized security testing only

---

# Author

Ayush
