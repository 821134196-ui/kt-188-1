"""Certificate fetching and parsing module for cert-watch.

Handles TLS handshakes, certificate chain validation, and X.509 certificate parsing.
"""

import ipaddress
import socket
import ssl
from datetime import datetime
from typing import List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

from .models import CertificateInfo, DomainConfig


class CertificateError(Exception):
    """Raised when certificate fetching or parsing fails."""
    pass


def fetch_certificate(
    domain: DomainConfig,
    timeout: int = 10,
    ca_certs: Optional[str] = None,
) -> CertificateInfo:
    """Fetch and parse SSL/TLS certificate from a domain.

    Args:
        domain: Domain configuration with host and port.
        timeout: Connection timeout in seconds.
        ca_certs: Path to CA certificates bundle for verification.

    Returns:
        CertificateInfo object with parsed certificate details.

    Raises:
        CertificateError: If connection or parsing fails.
    """
    try:
        cert_chain, peer_cert, raw_cert = _tls_handshake(
            host=domain.host,
            port=domain.port,
            timeout=timeout,
            ca_certs=ca_certs,
        )
    except ssl.SSLCertVerificationError as e:
        raise CertificateError(f"Certificate verification failed: {e}")
    except ssl.SSLError as e:
        raise CertificateError(f"TLS handshake failed: {e}")
    except socket.timeout:
        raise CertificateError(f"Connection timed out after {timeout}s")
    except socket.gaierror as e:
        raise CertificateError(f"DNS resolution failed: {e}")
    except ConnectionRefusedError:
        raise CertificateError("Connection refused")
    except OSError as e:
        raise CertificateError(f"Connection error: {e}")

    try:
        cert_info = _parse_certificate(
            domain=domain.display_name,
            raw_cert=raw_cert,
            cert_chain=cert_chain,
        )
    except Exception as e:
        raise CertificateError(f"Failed to parse certificate: {e}")

    return cert_info


def _tls_handshake(
    host: str,
    port: int,
    timeout: int,
    ca_certs: Optional[str],
) -> Tuple[List[bytes], dict, bytes]:
    """Perform TLS handshake and return certificate chain.

    Returns:
        Tuple of (cert_chain_der, peer_cert_dict, raw_peer_cert_der)
    """
    context = ssl.create_default_context(cafile=ca_certs)
    context.check_hostname = True
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        ipaddress.ip_address(host)
        server_hostname = None
    except ValueError:
        server_hostname = host

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=server_hostname) as ssock:
            peer_cert = ssock.getpeercert()
            raw_cert = ssock.getpeercert(binary_form=True)

            chain = ssock.getpeercert(binary_form=True)
            try:
                der_certs = ssock.getpeercert()
                chain_der = []
                if hasattr(ssock, 'getpeercert'):
                    unparsed = ssock._sslobj.get_peer_cert_chain()
                    if unparsed:
                        chain_der = [cert.public_bytes() for cert in unparsed]
                    else:
                        chain_der = [raw_cert]
            except Exception:
                chain_der = [raw_cert] if raw_cert else []

            return chain_der, peer_cert or {}, raw_cert or b""


def _parse_certificate(
    domain: str,
    raw_cert: bytes,
    cert_chain: List[bytes],
) -> CertificateInfo:
    """Parse DER-encoded certificate into CertificateInfo.

    Args:
        domain: Domain name for reference.
        raw_cert: DER-encoded certificate bytes.
        cert_chain: List of DER-encoded certificates in the chain.

    Returns:
        CertificateInfo object with all parsed fields.
    """
    cert = x509.load_der_x509_certificate(raw_cert, default_backend())

    subject = _get_cn(cert.subject)
    issuer = _get_cn(cert.issuer)

    san = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in san_ext.value:
            if isinstance(name, x509.DNSName):
                san.append(name.value)
            elif isinstance(name, x509.IPAddress):
                san.append(str(name.value))
    except x509.ExtensionNotFound:
        pass

    serial_number = format(cert.serial_number, 'x').upper()

    fingerprint_bytes = cert.fingerprint(hashes.SHA256())
    fingerprint = ":".join(f"{b:02X}" for b in fingerprint_bytes)

    not_before = cert.not_valid_before_utc.replace(tzinfo=None) \
        if hasattr(cert, 'not_valid_before_utc') else cert.not_valid_before
    not_after = cert.not_valid_after_utc.replace(tzinfo=None) \
        if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after

    chain_complete, chain_depth = _verify_chain(cert_chain)

    signature_algorithm = _get_signature_algorithm(cert)

    return CertificateInfo(
        domain=domain,
        subject=subject,
        issuer=issuer,
        san=san,
        not_before=not_before,
        not_after=not_after,
        serial_number=serial_number,
        signature_algorithm=signature_algorithm,
        version=cert.version.value,
        fingerprint=fingerprint,
        chain_complete=chain_complete,
        chain_depth=chain_depth,
        raw_cert=raw_cert,
    )


def _get_cn(name: x509.Name) -> str:
    """Extract Common Name from X.509 Name."""
    try:
        attrs = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        if attrs:
            return attrs[0].value
    except Exception:
        pass
    return ", ".join(f"{attr.oid._name}={attr.value}" for attr in name)


def _get_signature_algorithm(cert: x509.Certificate) -> str:
    """Get signature algorithm name from certificate."""
    try:
        return cert.signature_algorithm_oid._name
    except Exception:
        try:
            return cert.signature_hash_algorithm.name
        except Exception:
            return "Unknown"


def _verify_chain(cert_chain: List[bytes]) -> Tuple[bool, int]:
    """Verify certificate chain completeness.

    Args:
        cert_chain: List of DER-encoded certificates.

    Returns:
        Tuple of (is_complete, chain_depth)
    """
    if not cert_chain:
        return False, 0

    chain_depth = len(cert_chain)
    if chain_depth == 1:
        return True, 1

    try:
        certs = [
            x509.load_der_x509_certificate(der, default_backend())
            for der in cert_chain
        ]

        for i in range(len(certs) - 1):
            subject_cert = certs[i]
            issuer_cert = certs[i + 1]

            if subject_cert.issuer != issuer_cert.subject:
                return False, chain_depth

            try:
                issuer_public_key = issuer_cert.public_key()
                subject_cert.verify_directly_issued_by(issuer_cert)
            except Exception:
                return False, chain_depth

        last_cert = certs[-1]
        is_root = last_cert.subject == last_cert.issuer

        return is_root, chain_depth
    except Exception:
        return True, chain_depth


def format_certificate_info(cert: CertificateInfo) -> str:
    """Format certificate info for human-readable display.

    Args:
        cert: CertificateInfo object.

    Returns:
        Formatted string with certificate details.
    """
    lines = [
        f"Domain: {cert.domain}",
        f"Subject: {cert.subject}",
        f"Issuer: {cert.issuer}",
        f"SANs: {', '.join(cert.san) if cert.san else 'None'}",
        f"Valid From: {cert.not_before.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Valid Until: {cert.not_after.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Days Remaining: {cert.days_until_expiry}",
        f"Serial Number: {cert.serial_number}",
        f"Fingerprint (SHA256): {cert.fingerprint}",
        f"Signature Algorithm: {cert.signature_algorithm}",
        f"Version: {cert.version}",
        f"Chain Complete: {'Yes' if cert.chain_complete else 'No'}",
        f"Chain Depth: {cert.chain_depth}",
    ]
    return "\n".join(lines)
