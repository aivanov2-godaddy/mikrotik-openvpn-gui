"""In-memory validation for OpenVPN profile private keys.

OpenSSL is installed from pinned Alpine packages in the application image. The
export passphrase is passed through an inherited pipe descriptor, never argv,
and the decrypted key is returned only to the caller that builds the profile.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Final


class ProfileCryptoError(ValueError):
    """The RouterOS-exported key could not be safely prepared for delivery."""


_MAX_PEM_BYTES: Final = 256 * 1024
_MAX_PASSPHRASE_BYTES: Final = 1024
_PEM_DASHES = b"-" * 5


def _pem_marker(boundary: str, label: str) -> str:
    return "-" * 5 + boundary + " " + label + "-" * 5


def _pem_marker_bytes(boundary: bytes, label: bytes) -> bytes:
    return _PEM_DASHES + boundary + b" " + label + _PEM_DASHES


_ENCRYPTED_PRIVATE_KEY = b"ENCRYPTED PRIVATE KEY"
_RSA_PRIVATE_KEY = b"RSA PRIVATE KEY"
_EC_PRIVATE_KEY = b"EC PRIVATE KEY"
_PRIVATE_KEY = b"PRIVATE KEY"
_PRIVATE_KEY_LABELS = (
    _ENCRYPTED_PRIVATE_KEY,
    _RSA_PRIVATE_KEY,
    _EC_PRIVATE_KEY,
    _PRIVATE_KEY,
)
_ENCRYPTED_KEY_HEADER = re.compile(
    re.escape(_pem_marker_bytes(b"BEGIN", _ENCRYPTED_PRIVATE_KEY))
    + rb"|(?:"
    + b"|".join(
        re.escape(_pem_marker_bytes(b"BEGIN", label))
        for label in (_RSA_PRIVATE_KEY, _EC_PRIVATE_KEY)
    )
    + rb")[\r\n]+Proc-Type:\s*4,ENCRYPTED",
    re.IGNORECASE,
)
_PRIVATE_KEY_BLOCK = re.compile(
    b"(?:"
    + b"|".join(
        re.escape(_pem_marker_bytes(b"BEGIN", label))
        + rb".*?"
        + re.escape(_pem_marker_bytes(b"END", label))
        for label in _PRIVATE_KEY_LABELS
    )
    + b")",
    re.DOTALL,
)
_CERTIFICATE_BLOCK = re.compile(
    re.escape(_pem_marker_bytes(b"BEGIN", b"CERTIFICATE"))
    + rb".*?"
    + re.escape(_pem_marker_bytes(b"END", b"CERTIFICATE")),
    re.DOTALL,
)
_PROFILE_KEY_BLOCK = re.compile(r"<key>.*?</key>", re.IGNORECASE | re.DOTALL)


def _openssl() -> str:
    binary = shutil.which("openssl")
    if not binary:
        raise ProfileCryptoError("OpenSSL is unavailable for safe profile key validation")
    return binary


def _run_openssl(args: list[str], input_data: bytes, *, timeout: float = 10.0) -> bytes:
    try:
        result = subprocess.run(
            args,
            input=input_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=timeout,
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely") from error
    if not result.stdout or len(result.stdout) > _MAX_PEM_BYTES:
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely")
    return result.stdout


def _decrypt_key(encrypted_key: bytes, passphrase: bytes) -> bytes:
    if os.name == "nt":
        # OpenSSL's fd: passphrase source is not supported on Windows. The
        # production image is Alpine/Linux; fail closed in other runtimes.
        raise ProfileCryptoError("Safe OpenSSL passphrase input is unavailable on this platform")

    read_fd, write_fd = os.pipe()
    try:
        # OpenSSL's fd: source reads a line. The application uses URL-safe
        # random passphrases; callers with line breaks are rejected below.
        view = memoryview(passphrase + b"\n")
        while view:
            written = os.write(write_fd, view)
            view = view[written:]
    except OSError as error:
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely") from error
    finally:
        os.close(write_fd)

    try:
        args = [
            _openssl(), "pkey", "-inform", "PEM",
            "-passin", f"fd:{read_fd}", "-outform", "PEM",
        ]
        try:
            result = subprocess.run(
                args,
                input=encrypted_key,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=10.0,
                close_fds=True,
                pass_fds=(read_fd,),
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise ProfileCryptoError("OpenVPN profile key could not be prepared safely") from error
        if not result.stdout or len(result.stdout) > _MAX_PEM_BYTES:
            raise ProfileCryptoError("OpenVPN profile key could not be prepared safely")
        return result.stdout
    finally:
        os.close(read_fd)


def decrypt_and_validate_key(
    encrypted_key_pem: str | bytes,
    certificate_pem: str | bytes,
    passphrase: str,
) -> str:
    """Decrypt one encrypted PEM key in memory and verify it matches a cert.

    No key or passphrase is written to disk or placed in process arguments.
    Generic exceptions intentionally omit OpenSSL stderr and input values.
    """
    try:
        encrypted = encrypted_key_pem.encode("utf-8") if isinstance(encrypted_key_pem, str) else encrypted_key_pem
        certificate = certificate_pem.encode("utf-8") if isinstance(certificate_pem, str) else certificate_pem
        password = passphrase.encode("utf-8")
    except (AttributeError, UnicodeError) as error:
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely") from error
    if (
        not isinstance(encrypted, bytes)
        or not isinstance(certificate, bytes)
        or not password
        or b"\x00" in password
        or b"\n" in password
        or b"\r" in password
        or len(password) > _MAX_PASSPHRASE_BYTES
        or len(encrypted) > _MAX_PEM_BYTES
        or len(certificate) > _MAX_PEM_BYTES
    ):
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely")

    key_blocks = _PRIVATE_KEY_BLOCK.findall(encrypted)
    certificates = _CERTIFICATE_BLOCK.findall(certificate)
    if len(key_blocks) != 1 or len(certificates) != 1 or not _ENCRYPTED_KEY_HEADER.search(key_blocks[0]):
        raise ProfileCryptoError("RouterOS did not return one encrypted client private key and certificate")

    key_pem = _decrypt_key(encrypted, password)
    unencrypted_key_blocks = _PRIVATE_KEY_BLOCK.findall(key_pem)
    if (
        len(unencrypted_key_blocks) != 1
        or not key_pem.startswith(_pem_marker_bytes(b"BEGIN", _PRIVATE_KEY))
        or not key_pem.rstrip().endswith(_pem_marker_bytes(b"END", _PRIVATE_KEY))
    ):
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely")

    binary = _openssl()
    certificate_public_pem = _run_openssl(
        [binary, "x509", "-inform", "PEM", "-pubkey", "-noout"],
        certificate,
    )
    certificate_public_der = _run_openssl(
        [binary, "pkey", "-pubin", "-inform", "PEM", "-outform", "DER"],
        certificate_public_pem,
    )
    key_public_der = _run_openssl(
        [binary, "pkey", "-inform", "PEM", "-pubout", "-outform", "DER"],
        key_pem,
    )
    if certificate_public_der != key_public_der:
        raise ProfileCryptoError("Exported client private key does not match its certificate")
    try:
        return key_pem.decode("ascii")
    except UnicodeError as error:
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely") from error


def replace_inline_key(profile: str, encrypted_key_pem: str, private_key_pem: str) -> str:
    """Replace exactly the expected RouterOS inline key with validated PEM."""
    if not private_key_pem.startswith(_pem_marker("BEGIN", "PRIVATE KEY") + "\n"):
        raise ProfileCryptoError("OpenVPN profile key could not be prepared safely")
    if not private_key_pem.endswith("\n"):
        private_key_pem += "\n"
    matches = list(_PROFILE_KEY_BLOCK.finditer(profile))
    if len(matches) != 1:
        raise ProfileCryptoError("RouterOS profile must contain exactly one inline private key")
    match = matches[0]
    embedded_key = re.sub(r"^<key>|</key>$", "", match.group(0), flags=re.IGNORECASE)

    def normalize(value: str) -> str:
        return "\n".join(line.strip() for line in value.replace("\r\n", "\n").splitlines()).strip()

    if normalize(embedded_key) != normalize(encrypted_key_pem):
        raise ProfileCryptoError("RouterOS profile private key does not match the exported client key")
    return profile[:match.start()] + "<key>\n" + private_key_pem + "</key>" + profile[match.end():]
