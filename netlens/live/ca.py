"""Session certificate authority for the fake TLS servers.

A new CA is generated for every session and added to the Windows "Trusted Root Certification Authorities" store
of the machine, then removed when the session stops. Each server name the sample asks for gets its own
certificate signed by that CA, so clients that validate certificates through Windows (.NET WebClient/HttpClient,
PowerShell, WinHTTP, WinINet, Chromium browsers) accept the fake server and their HTTPS traffic is seen decrypted.
Clients with their own trust store (Python certifi, Firefox, Go/OpenSSL with bundled roots) or with certificate
pinning still refuse it; NetLens records the refusal.

The CA key only lives in memory and in a private temporary folder for the duration of the session: nothing that
trusts it survives a snapshot restore, and the store entry is deleted at stop anyway.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import shutil
import ssl
import subprocess
import tempfile
import threading

CA_NAME = "NetLens session CA"


def available() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


class SessionCA:
    def __init__(self, log=print):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        self._x509, self._hashes, self._ser = x509, hashes, serialization
        self._eku, self._oid = ExtendedKeyUsageOID, NameOID
        self.log = log
        self.lock = threading.Lock()
        self.dir = tempfile.mkdtemp(prefix="netlens-ca-")
        self.contexts: dict[str, ssl.SSLContext] = {}
        self.installed = False
        now = dt.datetime.now(dt.timezone.utc)
        self.not_before = now - dt.timedelta(days=2)
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetLens")])
        self.ca_name = name
        ski = x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key())
        self.ca_cert = (x509.CertificateBuilder()
                        .subject_name(name).issuer_name(name)
                        .public_key(self.ca_key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(self.not_before)
                        .not_valid_after(now + dt.timedelta(days=730))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                     content_commitment=False, key_encipherment=False,
                                                     data_encipherment=False, key_agreement=False,
                                                     encipher_only=False, decipher_only=False), critical=True)
                        .add_extension(ski, critical=False)
                        .sign(self.ca_key, hashes.SHA256()))
        self.serial_hex = format(self.ca_cert.serial_number, "x")
        self.ca_path = os.path.join(self.dir, "netlens-ca.cer")
        with open(self.ca_path, "wb") as fh:
            fh.write(self.ca_cert.public_bytes(serialization.Encoding.DER))
        # one key for every server certificate: signing is fast, generating RSA keys is not
        self.leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.key_path = os.path.join(self.dir, "leaf.key")
        with open(self.key_path, "wb") as fh:
            fh.write(self.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))

    # --- Windows trust store ---------------------------------------------------------------------------
    @staticmethod
    def _certutil(*args: str) -> tuple[int, str]:
        try:
            r = subprocess.run(["certutil", *args], capture_output=True, text=True, timeout=30,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.SubprocessError) as e:
            return -1, str(e)

    def install(self) -> bool:
        """Adds the CA to the machine's trusted roots (needs Administrator rights, which the live mode has)."""
        self._remove_stale()
        rc, out = self._certutil("-f", "-addstore", "Root", self.ca_path)
        self.installed = rc == 0
        if self.installed:
            self.log(f"TLS: '{CA_NAME}' trusted by Windows for this session (removed at stop): clients that "
                     f"validate certificates through Windows are decrypted too")
        else:
            self.log(f"TLS: could not add the session CA to the trusted roots ({out.strip()[:160]}); "
                     f"only clients that do not check certificates will be decrypted")
        return self.installed

    def _remove_stale(self) -> None:
        """A CA left by a session that did not stop cleanly (crash, power off)."""
        for _ in range(10):
            rc, _out = self._certutil("-delstore", "Root", CA_NAME)
            if rc != 0:
                break

    def uninstall(self) -> None:
        if self.installed:
            rc, out = self._certutil("-delstore", "Root", self.serial_hex)
            if rc != 0:
                self.log(f"TLS: could not remove the session CA ({out.strip()[:160]}); remove '{CA_NAME}' "
                         f"from the trusted roots or restore the snapshot")
            self.installed = False
        shutil.rmtree(self.dir, ignore_errors=True)

    # --- server certificates ---------------------------------------------------------------------------
    def context_for(self, name: str | None) -> ssl.SSLContext:
        """SSL context presenting a certificate for `name` (a host name or an IP address)."""
        name = (name or "localhost").strip().rstrip(".").lower() or "localhost"
        with self.lock:
            ctx = self.contexts.get(name)
            if ctx is not None:
                return ctx
            path = self._issue(name)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                pass
            ctx.load_cert_chain(path, self.key_path)
            self.contexts[name] = ctx
            return ctx

    def _issue(self, name: str) -> str:
        x509, NameOID = self._x509, self._oid
        sans: list = []
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            sans.append(x509.DNSName(name))
            parts = name.split(".")
            if len(parts) > 2:                       # also cover sibling names (cdn1.x.com, cdn2.x.com)
                sans.append(x509.DNSName("*." + ".".join(parts[1:])))
        cn = name if len(name) <= 64 else name[:64]
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                .issuer_name(self.ca_name)
                .public_key(self.leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(self.not_before)
                .not_valid_after(now + dt.timedelta(days=90))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([self._eku.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()),
                               critical=False)
                .sign(self.ca_key, self._hashes.SHA256()))
        pem = cert.public_bytes(self._ser.Encoding.PEM) + self.ca_cert.public_bytes(self._ser.Encoding.PEM)
        safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in name)[:80]
        path = os.path.join(self.dir, f"{safe}.pem")
        with open(path, "wb") as fh:
            fh.write(pem)
        return path
