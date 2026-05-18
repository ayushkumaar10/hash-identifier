import argparse
import sys

from dataclasses import dataclass
from typing import Literal

from rich.console import Console
from rich.table import Table

Confidence = Literal["high", "medium", "low"]

@dataclass(frozen=True, slots=True)
class HashCandidate:
    algorithm: str
    confidence: Confidence
    reason: str

PREFIX_RULES = [

    # Argon2
    ("$argon2id$", "Argon2id", "modern Argon2 hash"),
    ("$argon2i$", "Argon2i", "side-channel resistant"),
    ("$argon2d$", "Argon2d", "GPU resistant"),

    # bcrypt
    ("$2a$", "bcrypt", "bcrypt 2a variant"),
    ("$2b$", "bcrypt", "bcrypt current variant"),
    ("$2x$", "bcrypt", "bcrypt 2x variant"),
    ("$2y$", "bcrypt", "bcrypt 2y variant"),

    # Unix crypt
    ("$1$", "MD5-crypt", "Unix MD5 crypt"),
    ("$5$", "SHA256-crypt", "Unix SHA256 crypt"),
    ("$6$", "SHA512-crypt", "Unix SHA512 crypt"),

    # Apache
    ("$apr1$", "Apache MD5", "Apache htpasswd MD5"),

    # PHP
    ("$P$", "phpass", "WordPress/phpass"),
    ("$H$", "phpass", "phpass variant"),

    # Kerberos
    ("$krb5tgs$", "Kerberos TGS", "Kerberos service ticket"),
    ("$krb5asrep$", "Kerberos AS-REP", "Kerberos AS-REP roast"),

    # Django
    ("pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django password hash"),
]

HEX_LENGTH_RULES = {

    16: [
        "MySQL323",
        "CRC64"
    ],

    32: [
        "MD5",
        "NTLM",
        "MD4",
        "LM",
        "RIPEMD-128"
    ],

    40: [
        "SHA1",
        "RIPEMD-160"
    ],

    56: [
        "SHA224"
    ],

    64: [
        "SHA256",
        "SHA3-256",
        "BLAKE2s-256"
    ],

    96: [
        "SHA384"
    ],

    128: [
        "SHA512",
        "SHA3-512",
        "Whirlpool",
        "BLAKE2b-512"
    ],
}

HEX_CHARSET = frozenset(
    "0123456789abcdefABCDEF"
)

BANNER = r"""
██╗  ██╗ █████╗ ███████╗██╗  ██╗    ██╗██████╗ ███████╗███╗   ██╗████████╗██╗███████╗██╗███████╗██████╗
██║  ██║██╔══██╗██╔════╝██║  ██║    ██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝██║██╔════╝██║██╔════╝██╔══██╗
███████║███████║███████╗███████║    ██║██║  ██║█████╗  ██╔██╗ ██║   ██║   ██║█████╗  ██║█████╗  ██████╔╝
██╔══██║██╔══██║╚════██║██╔══██║    ██║██║  ██║██╔══╝  ██║╚██╗██║   ██║   ██║██╔══╝  ██║██╔══╝  ██╔══██╗
██║  ██║██║  ██║███████║██║  ██║    ██║██████╔╝███████╗██║ ╚████║   ██║   ██║██║     ██║███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝     ╚═╝╚══════╝╚═╝  ╚═╝
"""

def _is_hex(text: str) -> bool:
    return bool(text) and all(
        c in HEX_CHARSET for c in text
    )

def identify(raw_input: str) -> list[HashCandidate]:

    text = raw_input.strip()

    if not text:
        return []

    for prefix, algorithm, note in PREFIX_RULES:

        if text.startswith(prefix):

            return [
                HashCandidate(
                    algorithm=algorithm,
                    confidence="high",
                    reason=f"prefix `{prefix}` — {note}"
                )
            ]

    if _is_hex(text):

        algorithms = HEX_LENGTH_RULES.get(
            len(text),
            []
        )

        candidates = []

        for index, algorithm in enumerate(algorithms):

            confidence = (
                "medium"
                if index == 0
                else "low"
            )

            candidates.append(
                HashCandidate(
                    algorithm=algorithm,
                    confidence=confidence,
                    reason=f"{len(text)} hex chars"
                )
            )

        return candidates
    
    if text.startswith("eyJ"):

        return [
            HashCandidate(
                algorithm="JWT (not a hash)",
                confidence="low",
                reason="looks like JWT token"
            )
        ] 

    if any(c in text for c in "+/=") and len(text) > 8:

        return [
            HashCandidate(
                algorithm="Base64 blob (not a hash)",
                confidence="low",
                reason="contains base64 characters"
            )
        ]

    return []

def _build_argument_parser():

    parser = argparse.ArgumentParser(
        prog="hashid",
        description="Identify hash algorithms"
    )

    parser.add_argument(
        "hash",
        help="Hash to identify"
    )

    return parser

def _render_table(raw_input, candidates, console):

    table = Table(
        title=f"Candidates for: {raw_input}"
    )

    table.add_column("algorithm")
    table.add_column("confidence")
    table.add_column("reason")

    for candidate in candidates:

        table.add_row(
            candidate.algorithm,
            candidate.confidence,
            candidate.reason
        )

    console.print(table)

def main() -> int:

    parser = _build_argument_parser()

    args = parser.parse_args()

    console = Console()
 
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")

    candidates = identify(args.hash)

    if not candidates:
        console.print("[red]No match found[/red]")
        return 1

    _render_table(
        args.hash,
        candidates,
        console
    )

    return 0

if __name__ == "__main__":
    sys.exit(main())
