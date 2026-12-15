from __future__ import annotations

import datetime
import logging
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

logger = logging.getLogger(__name__)

class TLSEngine:
    """
    Direct Dynamic TLS Interception & Certificate Authority Engine.
    Generates dynamic Root CA and on-the-fly domain certificates to overcome
    the TLS encryption barrier on intercepted HTTPS flows.
    """
    def __init__(self):
        self.ca_key: rsa.RSAPrivateKey | None = None
        self.ca_cert: x509.Certificate | None = None
        self._cert_cache: dict[str, tuple[x509.Certificate, rsa.RSAPrivateKey]] = {}
        self._initialize_ca()

    def _initialize_ca(self) -> None:
        """Generates self-signed Root CA certificate and private key."""
        try:
            self.ca_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Systems Update Protocol CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Systems Update Protocol Root CA"),
            ])
            self.ca_cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(self.ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
                .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650))
                .add_extension(
                    x509.BasicConstraints(ca=True, path_length=None),
                    critical=True,
                )
                .sign(self.ca_key, hashes.SHA256())
            )
            logger.info("Generated Root CA for TLS interception.")
        except Exception as e:
            logger.error(f"Failed to initialize TLS CA: {e}", exc_info=True)

    def generate_cert_for_domain(self, domain: str) -> tuple[bytes, bytes]:
        """
        Dynamically generates a domain certificate signed by our Root CA.
        Returns (cert_pem_bytes, key_pem_bytes).
        """
        try:
            key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, domain),
            ])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self.ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
                .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
                .add_extension(
                    x509.SubjectAlternativeName([x509.DNSName(domain)]),
                    critical=False,
                )
                .sign(self.ca_key, hashes.SHA256())
            )

            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            )
            return cert_pem, key_pem
        except Exception as e:
            logger.error(f"Failed to generate certificate for {domain}: {e}", exc_info=True)
            raise

    def get_server_ssl_context(self, domain: str) -> ssl.SSLContext:
        """Creates an SSLContext configured with dynamic certificate for domain."""
        import os
        import tempfile

        cert_pem, key_pem = self.generate_cert_for_domain(domain)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)

        with tempfile.NamedTemporaryFile(delete=False) as cert_file, \
             tempfile.NamedTemporaryFile(delete=False) as key_file:
            try:
                cert_file.write(cert_pem)
                cert_file.flush()
                key_file.write(key_pem)
                key_file.flush()
                ctx.load_cert_chain(certfile=cert_file.name, keyfile=key_file.name)
            finally:
                if os.path.exists(cert_file.name):
                    os.unlink(cert_file.name)
                if os.path.exists(key_file.name):
                    os.unlink(key_file.name)

        return ctx

tls_engine = TLSEngine()
