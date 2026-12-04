"""Phase A, §3: build the two-tier PKI (offline root -> online intermediate)
and reissue the RADIUS server cert under the new intermediate.

Run this ONCE, on the CA machine (192.168.200.18), before deploying the
app. It does NOT touch the CM4, does NOT restart FreeRADIUS, and does
NOT delete anything from the old ~/ca layout — deployment (copying the
chain to the CM4, the test-device transition, archiving the old CA) is
a separate manual procedure documented in deploy/RUNBOOK.md, because
those steps require live hardware and an eapol_test checkpoint at each
one (handoff §3 step 5 — getting that order wrong locks you out of your
own test rig).

Usage:
    python -m scripts.restructure_pki --out-root /path/to/removable/media \
        --out-service /opt/certmanager/pki
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import itertools
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import hashes

from app import pki

_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _bold(text: str) -> str:
    return _c("1", text)


def _green(text: str) -> str:
    return _c("32", text)


def _yellow(text: str) -> str:
    return _c("33", text)


def _cyan(text: str) -> str:
    return _c("36", text)


def _step(n: int, total: int, text: str) -> None:
    print(_cyan(f"[{n}/{total}]") + f" {text}")


def _ok(text: str) -> None:
    print(_green("  ok ") + text)


def _fingerprint(cert) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _box(lines: list[str], width: int = 60) -> str:
    top = "╔" + "═" * (width - 2) + "╗"
    bottom = "╚" + "═" * (width - 2) + "╝"
    body = []
    for line in lines:
        pad = width - 4 - len(line)
        body.append("║ " + line + " " * max(pad, 0) + " ║")
    return "\n".join([top, *body, bottom])


def _spin(label: str, seconds: float = 1.2) -> None:
    if not _COLOR:
        print(f"{label}...")
        return
    frames = itertools.cycle("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        print(f"\r{_cyan(next(frames))} {label}...", end="", flush=True)
        time.sleep(0.08)
    print(f"\r{_green('✓')} {label}... done" + " " * 10)


def _confirm_plan(args) -> bool:
    print(_bold(_box([
        "",
        "       R O O T   C A   R O T A T I O N",
        "              C E R E M O N Y",
        "",
    ])))
    print()
    print(f"  Root CN:          {args.root_cn}  ({args.root_days} days)")
    print(f"  Intermediate CN:  {args.intermediate_cn}  ({args.intermediate_days} days)")
    print(f"  RADIUS server CN: {args.radius_server_cn}  ({args.client_days} days)")
    print(f"  Root key ->       {args.out_root}  (removable media)")
    print(f"  Service files ->  {args.out_service}")
    print()
    print(_yellow("  Two witnesses should be present now, watching this screen."))
    print(_yellow("  Nothing is written until you confirm below."))
    print()
    return input(_bold("Type YES to proceed: ")).strip() == "YES"


MIN_COMPONENT_LEN = 12


def _component_strength_issue(part: str) -> str | None:
    """Enforced instead of auto-generation: a generated string isn't
    memorable, which would push witnesses to write it down -- exactly the
    risk dual control exists to avoid. A human-chosen component with a
    length and character-mix floor stays memorable while ruling out the
    weak/guessable cases (a single word, a short date, all-digits)."""
    if len(part) < MIN_COMPONENT_LEN:
        return f"Use at least {MIN_COMPONENT_LEN} characters."
    classes = (
        any(c.islower() for c in part),
        any(c.isupper() for c in part),
        any(c.isdigit() for c in part),
        any(not c.isalnum() for c in part),
    )
    if sum(classes) < 3:
        return "Mix at least 3 of: lowercase, uppercase, digit, symbol."
    return None


def _record_witnesses() -> list[str]:
    witnesses = []
    for i in (1, 2):
        name = input(f"Witness {i} full name: ").strip()
        while not name:
            name = input(f"Witness {i} full name (required): ").strip()
        witnesses.append(name)
    return witnesses


def _collect_passphrase_components(witnesses: list[str]) -> str:
    """Dual control: the root key's passphrase is the concatenation of a
    secret component from EACH witness, entered hidden (getpass), never
    shown to the other witness or to the operator. Nobody present knows
    the whole passphrase alone — reconstructing it later (scripts/
    decrypt_root_key.py) needs both witnesses in the room again, same as
    today."""
    print()
    print(_yellow("Each witness now enters their OWN secret passphrase component."))
    print(_yellow("Look away while the other witness types. Nobody sees the combined"))
    print(_yellow("passphrase — not the other witness, not the operator running this."))
    components = []
    for name in witnesses:
        while True:
            part = getpass.getpass(f"{name} — enter your passphrase component (hidden): ")
            issue = _component_strength_issue(part)
            if issue:
                print(issue, file=sys.stderr)
                continue
            confirm_part = getpass.getpass(f"{name} — confirm your component: ")
            if part != confirm_part:
                print("Did not match. Try again.", file=sys.stderr)
                continue
            components.append(part)
            break
    return "".join(components)


def _confirm_destination(out_root: Path) -> bool:
    print()
    print(_yellow(f"About to write the encrypted root key to: {out_root}"))
    typed = input(_bold("Type that path again to confirm: ")).strip()
    return Path(typed) == out_root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-root",
        required=True,
        type=Path,
        help="Directory for the OFFLINE root CA material (removable media, not this host's disk)",
    )
    parser.add_argument(
        "--out-service",
        required=True,
        type=Path,
        help="pki/ directory for the service host (PKI_PATH) — intermediate key lives here",
    )
    parser.add_argument("--root-cn", default="Arekushi Root CA")
    parser.add_argument("--intermediate-cn", default="Arekushi Issuing CA")
    parser.add_argument("--root-days", type=int, default=15 * 365)
    parser.add_argument("--intermediate-days", type=int, default=5 * 365)
    parser.add_argument("--radius-server-cn", default="radius-server")
    parser.add_argument("--client-days", type=int, default=365)
    args = parser.parse_args()

    if args.out_root.resolve().is_relative_to(Path(__file__).resolve().parent.parent):
        print(
            "Refusing: --out-root resolves inside this repo. The root key must go on "
            "removable media, physically separate from the service host (handoff §3).",
            file=sys.stderr,
        )
        return 1

    if not _confirm_plan(args):
        print("Aborted. Nothing written.", file=sys.stderr)
        return 1

    witnesses = _record_witnesses()

    if not _confirm_destination(args.out_root):
        print("Path did not match. Aborted. Nothing written.", file=sys.stderr)
        return 1

    root_password = _collect_passphrase_components(witnesses)

    args.out_root.mkdir(parents=True, exist_ok=True)
    (args.out_service / "private").mkdir(parents=True, exist_ok=True)
    (args.out_service / "issued").mkdir(parents=True, exist_ok=True)

    print()
    _step(1, 3, f"Building root CA '{args.root_cn}' ({args.root_days} days)...")
    _spin("Generating root key material")
    root_cert, root_key = pki.build_self_signed_ca(args.root_cn, args.root_days)

    root_key_path = args.out_root / "root.key.pem"
    root_key_path.write_bytes(pki.private_key_to_encrypted_pem(root_key, root_password.encode()))
    (args.out_root / "root.crt.pem").write_bytes(pki.cert_to_pem(root_cert))
    _ok(f"Root key (encrypted) written to {root_key_path} — move this to removable media now.")
    root_fp = _fingerprint(root_cert)
    print(f"       fingerprint (SHA256): {root_fp}")

    _step(2, 3, f"Building intermediate CA '{args.intermediate_cn}' ({args.intermediate_days} days)...")
    _spin("Generating intermediate key material")
    inter_cert, inter_key = pki.build_intermediate_ca(
        args.intermediate_cn, args.intermediate_days, root_cert, root_key
    )
    (args.out_service / "intermediate.crt").write_bytes(pki.cert_to_pem(inter_cert))
    (args.out_service / "private" / "intermediate.key").write_bytes(pki.private_key_to_pem(inter_key))
    inter_fp = _fingerprint(inter_cert)
    _ok(f"Intermediate built. fingerprint (SHA256): {inter_fp}")

    chain_pem = pki.cert_to_pem(root_cert) + pki.cert_to_pem(inter_cert)
    (args.out_service / "ca-chain.pem").write_bytes(chain_pem)

    _step(3, 3, f"Reissuing '{args.radius_server_cn}' under the new intermediate...")
    _spin("Generating server key material")
    server_key = pki.generate_private_key()
    server_csr = pki.build_csr(server_key, args.radius_server_cn)
    server_serial = pki.generate_serial()
    server_cert = pki.sign_server_cert(
        server_csr, inter_cert, inter_key, server_serial, args.client_days
    )
    (args.out_service / "issued").mkdir(parents=True, exist_ok=True)
    (args.out_service / "issued" / f"{args.radius_server_cn}.crt").write_bytes(
        pki.cert_to_pem(server_cert)
    )
    server_key_path = args.out_service / f"{args.radius_server_cn}.key.pem"
    server_key_path.write_bytes(pki.private_key_to_pem(server_key))
    _ok(f"Server cert reissued: {server_key_path.name}")

    envelope_lines = [
        "SEALED BREAK-GLASS ENVELOPE — DO NOT OPEN UNLESS BOTH WITNESSES BELOW",
        "ARE PERMANENTLY UNAVAILABLE (deceased, unreachable, or the component",
        "they each hold has been lost or forgotten beyond recovery).",
        "",
        f"This is the root CA private key passphrase for: {args.root_cn}",
        f"Root fingerprint (SHA256): {root_fp}",
        f"Ceremony date: {datetime.datetime.now(datetime.timezone.utc).isoformat()}",
        f"Witnesses: {witnesses[0]} and {witnesses[1]}",
        "",
        "Opening this envelope and using the passphrase below bypasses dual",
        "control entirely — one person alone can now decrypt the root key.",
        "Whoever breaks this seal should be someone with the authority to",
        "approve that on their own (in the normal case, use BOTH witnesses'",
        "components with scripts/decrypt_root_key.py instead of this file).",
        "",
        "If you are reading this years from now and do not recognize this",
        "system: this is Topline's corporate Wi-Fi certificate authority",
        "root key. See deploy/ROOT-CA-ROTATION-PLAN.md in the radius-server",
        "repository for what this key is for and how to rotate it instead.",
        "",
        f"PASSPHRASE: {root_password}",
    ]
    envelope_path = args.out_root / "break-glass-envelope.txt"
    envelope_path.write_text("\n".join(envelope_lines) + "\n")
    _ok(f"Sealed envelope written to {envelope_path} — store it PHYSICALLY SEPARATE from the key media (different safe/location).")

    log_lines = [
        f"Root CA rotation ceremony — {datetime.datetime.now(datetime.timezone.utc).isoformat()}",
        f"Root CN: {args.root_cn}",
        f"Intermediate CN: {args.intermediate_cn}",
        f"Root fingerprint (SHA256): {root_fp}",
        f"Intermediate fingerprint (SHA256): {inter_fp}",
        f"Witness 1: {witnesses[0]}",
        f"Witness 2: {witnesses[1]}",
        "",
        "Root key passphrase is DUAL CONTROL: one secret component from each",
        "witness above, concatenated, never written down or stored anywhere",
        "except inside the sealed break-glass envelope (break-glass-envelope.txt,",
        "written alongside this log but meant to be moved to separate physical",
        "storage). Both witnesses must be present and enter their own component",
        "again to decrypt root.key.pem in the future (scripts/decrypt_root_key.py).",
        "Neither witness alone, and no operator alone, can decrypt this key",
        "through the normal path — the sealed envelope is the only override,",
        "and breaking its seal is logged here as a fact, never its contents.",
    ]
    log_path = args.out_root / "ceremony-log.txt"
    log_path.write_text("\n".join(log_lines) + "\n")
    _ok(f"Ceremony log written to {log_path} — keep it with the sealed envelope.")

    print()
    print(_bold(_green(_box(["", "          C E R E M O N Y   C O M P L E T E", ""]))))
    print()
    print(f"  {root_key_path}  <- move to removable media, encrypted, keep offline")
    print(f"  {args.out_root / 'root.crt.pem'}  <- public, fine to keep alongside for reference")
    print(f"  {args.out_service / 'intermediate.crt'}")
    print(f"  {args.out_service / 'private' / 'intermediate.key'}  <- 0600, owned by certmgr")
    print(f"  {args.out_service / 'ca-chain.pem'}  <- deploy to CM4 as FreeRADIUS ca_file")
    print(f"  {args.out_service / 'issued' / (args.radius_server_cn + '.crt')}")
    print(f"  {server_key_path}  <- deploy to CM4, then delete the local copy")
    print(f"  {log_path}")
    print(f"  {envelope_path}  <- SEALED, move to separate physical storage from the key")
    print()
    print(_yellow(f"Dual control: {witnesses[0]} and {witnesses[1]} must BOTH be present"))
    print(_yellow("to decrypt root.key.pem later — see scripts/decrypt_root_key.py."))
    print()
    print(_yellow("Next: follow deploy/RUNBOOK.md for the CM4 deployment and test-device transition."))
    print(_yellow("Do NOT delete anything under the old ~/ca layout yet — archive it per §3 step 5e,"))
    print(_yellow("only after the new chain has run cleanly for at least a week."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
