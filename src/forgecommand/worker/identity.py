"""The worker's identity: its own key (made here, never sent anywhere), the certificate the controller's authority signed for it, and the authority's certificate.

The private key is made with the OpenSSL command-line tool on this machine, in a file only this user can read (mode 0600), and only the *request* leaves the machine.  The authority
certificate is trusted only after its fingerprint equals the one inside the enrollment code (the way a cluster join checks its certificate authority).
"""
from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from ..machine_ca import (MachineAuthorityError, canonical_pem, fingerprint_of, parse_openssl_date, require_modern_openssl, run_openssl)


class WorkerIdentity:
    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    @property
    def key_path(self) -> Path:
        return self.directory / "machine.key"

    @property
    def certificate_path(self) -> Path:
        return self.directory / "machine.crt"

    @property
    def authority_path(self) -> Path:
        return self.directory / "authority.crt"

    def _private_directory(self) -> None:
        self.directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise MachineAuthorityError(f"{self.directory} must be a real directory so this machine's key stays private.")
        os.chmod(self.directory, 0o700)

    @property
    def pending_authority_path(self) -> Path:
        return self.directory / "authority.crt.next"

    def has_certificate(self) -> bool:
        self._roll_forward()
        return self.key_path.is_file() and self.certificate_path.is_file() and self.authority_path.is_file()

    def _roll_forward(self) -> None:
        """A renewal writes the new key and the new certificate as a pair; if this process stopped between the two replacements, finish the pair (it was already checked)."""
        key_next, cert_next = self.directory / "machine.key.next", self.directory / "machine.crt.next"
        if key_next.is_file() and cert_next.is_file():
            os.replace(key_next, self.key_path)
            os.chmod(self.key_path, 0o600)
            os.replace(cert_next, self.certificate_path)

    def store_authority(self, pem: str, expected_fingerprint: str, *, pending: bool = False) -> str:
        """Keep the authority's certificate, but only when it is the one certificate the enrollment code named.  What is written is the canonical form of that one certificate, never
        the text that was received (a second certificate appended to the first has the first one's fingerprint).  ``pending`` keeps it beside the trusted one until enrollment succeeds."""
        found = fingerprint_of(pem)
        if found != expected_fingerprint:
            raise MachineAuthorityError("The controller's certificate authority is not the one the enrollment code names, so this machine did not trust it and nothing was sent. "
                                        "Check that you are enrolling with the right controller address and a code made by that controller.")
        self._private_directory()
        self._write(self.pending_authority_path if pending else self.authority_path, canonical_pem(pem).encode("ascii"), 0o644)
        return found

    def promote_authority(self) -> None:
        if self.pending_authority_path.is_file():
            os.replace(self.pending_authority_path, self.authority_path)

    def make_request(self, *, renewal: bool = False) -> str:
        """A certificate request for a key made here.  The first request makes the key (an earlier one from a failed attempt is reused); a renewal makes a new key that replaces the
        old one only when the controller has signed it."""
        require_modern_openssl()
        self._private_directory()
        key = self.directory / "machine.key.next" if renewal else self.key_path
        if renewal and key.exists():
            key.unlink()
        if not key.exists():
            old = os.umask(0o077)
            try:
                made = run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)])
            finally:
                os.umask(old)
            if made.returncode != 0 or not key.is_file():
                raise MachineAuthorityError("This machine's key could not be made (" + " ".join(made.stderr.decode("utf-8", "replace").split())[:160] + ").")
            os.chmod(key, 0o600)
        with tempfile.TemporaryDirectory(dir=self.directory) as scratch:
            config = Path(scratch) / "request.cnf"
            config.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=forgecommand-worker\n", encoding="utf-8")
            request = run_openssl(["req", "-new", "-config", str(config), "-key", str(key)])
        text = request.stdout.decode("ascii", "replace")
        if request.returncode != 0 or "BEGIN CERTIFICATE REQUEST" not in text:
            raise MachineAuthorityError("This machine's certificate request could not be made (" + " ".join(request.stderr.decode("utf-8", "replace").split())[:160] + ").")
        return text

    def _public_key(self, *, certificate: str | None = None, key: Path | None = None) -> str:
        if certificate is not None:
            done = run_openssl(["x509", "-noout", "-pubkey"], certificate.encode("ascii"))
        else:
            done = run_openssl(["pkey", "-in", str(key), "-pubout"])
        if done.returncode != 0:
            raise MachineAuthorityError("A key or certificate could not be read.")
        return done.stdout.decode("ascii", "replace").strip()

    def store_certificate(self, pem: str, *, renewed: bool = False) -> None:
        """Keep the certificate the controller signed, but only when it is for the key made here.  A renewal replaces the key and the certificate as a pair."""
        self._private_directory()
        pem = canonical_pem(pem)
        key = self.directory / "machine.key.next" if renewed else self.key_path
        if renewed and not key.is_file():
            raise MachineAuthorityError("There is no pending key for the renewed certificate.")
        if self._public_key(certificate=pem) != self._public_key(key=key):
            raise MachineAuthorityError("The certificate the controller returned is not for this machine's key, so it was not kept.")
        if not renewed:
            self._write(self.certificate_path, pem.encode("ascii"), 0o644)
            return
        self._write(self.directory / "machine.crt.next", pem.encode("ascii"), 0o644)
        self._roll_forward()

    @staticmethod
    def _write(path: Path, data: bytes, mode: int) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix=".id-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def seconds_until_expiry(self) -> float | None:
        """How long the certificate has left on THIS machine's clock (only a hint for when to renew: the controller's clock decides whether it is accepted)."""
        if not self.certificate_path.is_file():
            return None
        done = run_openssl(["x509", "-in", str(self.certificate_path), "-noout", "-enddate"])
        if done.returncode != 0:
            return None
        try:
            return (parse_openssl_date(done.stdout.decode("utf-8", "replace")) - datetime.now(UTC)).total_seconds()
        except MachineAuthorityError:
            return None
