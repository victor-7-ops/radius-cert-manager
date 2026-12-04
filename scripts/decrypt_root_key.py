"""Reconstruct the root CA key's passphrase from both witnesses present at
the rotation ceremony (scripts/restructure_pki.py) and decrypt root.key.pem.

The passphrase was never written down anywhere — it only ever existed as
the concatenation of two secret components, one per witness, entered
hidden and never shown to each other or to the operator. The same two
people (named in ceremony-log.txt next to the key) must be physically
present again and re-enter their own component to use this key. Neither
witness alone, and no operator alone, can do this.

Usage:
    python -m scripts.decrypt_root_key --key /path/to/root.key.pem \
        [--out /path/to/decrypted-root.key.pem]

With --out omitted, this only VERIFIES the passphrase and prints the
cert's identity — nothing decrypted is written to disk. Pass --out only
when the plaintext key is actually needed (e.g. signing a new
intermediate); delete that file the moment you're done with it.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization

from app import pki


def _collect_components() -> str:
    print("Both witnesses from the ceremony log must be present.")
    components = []
    for i in (1, 2):
        name = input(f"Witness {i} full name (must match ceremony-log.txt): ").strip()
        part = getpass.getpass(f"{name} — enter your passphrase component (hidden): ")
        components.append(part)
    return "".join(components)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", required=True, type=Path, help="Path to root.key.pem")
    parser.add_argument(
        "--out", type=Path, default=None,
        help="Write the decrypted key here (default: verify only, write nothing)",
    )
    args = parser.parse_args()

    if not args.key.exists():
        print(f"Not found: {args.key}", file=sys.stderr)
        return 1

    passphrase = _collect_components()

    try:
        key = pki.load_key_pem(args.key, password=passphrase.encode())
    except (ValueError, TypeError):
        print("Wrong passphrase, or one component doesn't match. Nothing decrypted.", file=sys.stderr)
        return 1

    pub = key.public_key()
    fp_input = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    print("Passphrase correct — key decrypted in memory.")
    print(f"Public key SHA256: {hashlib.sha256(fp_input).hexdigest()}")
    print("Cross-check this against the root cert's own key before trusting it.")

    if args.out:
        args.out.write_bytes(pki.private_key_to_pem(key))
        print(f"Decrypted key written to {args.out} — delete it the moment you're done.")
    else:
        print("No --out given: nothing written to disk, this was verify-only.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
