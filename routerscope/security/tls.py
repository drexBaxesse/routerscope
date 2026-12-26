"""Certificate inspection and findings from observed evidence."""
import socket
import ssl
import warnings
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from routerscope.core.models import Finding


LEGACY = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)


def _context(verify: bool, legacy: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify:  # collection only: a normal handshake (ClientHello, including
        # the server name, is sent) but no application data
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():  # reading an old server is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("DEFAULT@SECLEVEL=0")
    if legacy:  # tolerate a server without RFC 5746; certificate checks are unchanged
        context.options |= LEGACY
    return context


def _handshake(host: str, port: int, timeout: float, context: ssl.SSLContext):
    with socket.create_connection((host, port), timeout) as raw, \
            context.wrap_socket(raw, server_hostname=host) as tls:
        return tls.get_unverified_chain(), tls.version()


def _fingerprint(chain) -> str:
    return x509.load_der_x509_certificate(chain[0]).fingerprint(hashes.SHA256()).hex()


def inspect(host: str, port: int, timeout: float = 4.0) -> dict[str, str]:
    """Take certificate details from the verified connection when it succeeds.

    A failed verification exposes no certificate, so it is then collected on
    separate connections before and after a second verification, and compared.
    """
    notes: list[str] = []
    legacy = False

    def attempt(verify: bool):
        nonlocal legacy
        try:
            return _handshake(host, port, timeout, _context(verify, legacy))
        except ssl.SSLError as exc:
            if legacy or "LEGACY_RENEGOTIATION" not in str(exc):
                raise
            legacy = True
            notes.append("server lacks secure renegotiation (RFC 5746); retried allowing it, "
                         "with certificate verification unchanged")
            return _handshake(host, port, timeout, _context(verify, True))

    def verified():
        try:
            return attempt(True), ""
        except ssl.SSLCertVerificationError as exc:
            return None, f"FAILED: {exc.verify_message}"
        except ssl.SSLError as exc:
            return None, f"NOT VERIFIED: handshake failed ({exc.reason or exc})"

    good, verdict = verified()
    if good:
        raw_chain, version = good
        verdict, binding = "trusted", "details and verdict from the same verified connection"
    else:
        raw_chain, version = attempt(False)
        again, second = verified()
        after = attempt(False)[0]
        seen = {_fingerprint(raw_chain), _fingerprint(after)}
        if again:
            seen.add(_fingerprint(again[0]))
            raw_chain, version = again
            verdict = "INCONSISTENT: verification failed once and succeeded once"
            binding = "details from the connection that verified"
        elif len(seen) > 1:
            verdict = f"INCONSISTENT: different certificates presented ({verdict})"
            binding = "the verdict cannot be tied to one certificate"
        else:
            verdict = second
            binding = ("separate connections; same fingerprint before and after "
                       "verification (not the same connection)")
        if len(seen) > 1:
            notes.append(f"certificate fingerprints seen: {', '.join(sorted(seen))}")
    chain = [x509.load_der_x509_certificate(c) for c in raw_chain]
    cert = chain[0]
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = ", ".join(str(n.value) for n in san)
    except x509.ExtensionNotFound:
        names = "none"
    key = cert.public_key()
    algorithm = cert.signature_hash_algorithm
    return {
        "Endpoint": f"{host}:{port}", "Verification": verdict, "TLS": version,
        "Certificate binding": binding,
        "Subject": cert.subject.rfc4514_string(), "Issuer": cert.issuer.rfc4514_string(),
        "SAN": names, "Valid from": cert.not_valid_before_utc.isoformat(),
        "Expires": cert.not_valid_after_utc.isoformat(),
        "SHA-256": cert.fingerprint(hashes.SHA256()).hex(),
        "Signature": algorithm.name if algorithm else "built-in (EdDSA)",
        "Key": f"{type(key).__name__} {getattr(key, 'key_size', '')}",
        "Chain": " > ".join(c.subject.rfc4514_string() for c in chain),
        "Secure renegotiation": "not supported" if legacy else "no problem seen",
        "Collection notes": "; ".join(notes) or "none",
    }


def findings(devices, certificates) -> list[Finding]:
    result = []
    for d in devices:
        for port, name, severity in ((23, "Telnet", "HIGH"), (21, "FTP", "MEDIUM")):
            if port in d.ports:
                result.append(Finding(
                    severity, "SUSPECTED", f"{name} port open on {d.ip}",
                    f"TCP {port} accepted a connection; protocol not verified",
                    f"Disable {name} if it is not needed."))
    for c in certificates:
        where = c["Endpoint"]
        if datetime.fromisoformat(c["Expires"]) < datetime.now(timezone.utc):
            result.append(Finding("MEDIUM", "CONFIRMED", f"Expired certificate on {where}",
                                  c["Expires"], "Renew or regenerate the certificate."))
        if c["Verification"].startswith("INCONSISTENT"):
            result.append(Finding(
                "MEDIUM", "CONFIRMED", f"Certificate changes between connections on {where}",
                c["Verification"], "Find out whether the device or something in the path "
                "serves more than one certificate."))
        elif c["Verification"] != "trusted":
            result.append(Finding(
                "LOW", "CONFIRMED", f"Certificate not verified on {where}",
                c["Verification"], "Common for self-signed router certificates. Compare "
                "the SHA-256 fingerprint before trusting it."))
        if c.get("Secure renegotiation") == "not supported":
            result.append(Finding("MEDIUM", "CONFIRMED", f"Legacy TLS renegotiation on {where}",
                                  "handshake refused without legacy compatibility",
                                  "Update the device firmware."))
        if c.get("TLS") in ("TLSv1", "TLSv1.1"):
            result.append(Finding("LOW", "CONFIRMED", f"Obsolete {c['TLS']} on {where}",
                                  c["TLS"], "Enable TLS 1.2 or later."))
        kind, _, size = c.get("Key", "").partition(" ")
        if kind.startswith("RSA") and size.isdigit() and int(size) < 2048:
            result.append(Finding("MEDIUM", "CONFIRMED", f"Short RSA key on {where}",
                                  f"{size} bits", "Use RSA 2048 bits or more."))
        if c["Signature"] in ("md5", "sha1"):
            result.append(Finding("MEDIUM", "CONFIRMED", f"Weak signature on {where}",
                                  c["Signature"], "Replace with a SHA-256 certificate."))
    return result
