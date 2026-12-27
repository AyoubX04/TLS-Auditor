
import socket
import ssl
import certifi

from cryptography import x509
from cryptography.x509.oid import ExtensionOID


def get_certificate_info(host, port=443, timeout=8):

    try:
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (host, port), timeout=timeout
        ) as sock:

            with context.wrap_socket(
                sock, server_hostname=host
            ) as tls_socket:

                der_certificate = tls_socket.getpeercert(
                    binary_form=True
                )

                certificate = x509.load_der_x509_certificate(
                    der_certificate
                )

                public_key = certificate.public_key()

                key_type = type(public_key).__name__
                key_size = public_key.key_size

                try:
                    san_extension = certificate.extensions.get_extension_for_oid(
                        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                    )

                    san = san_extension.value.get_values_for_type(
                        x509.DNSName
                    )

                except x509.ExtensionNotFound:
                    san = []

                return {
                    "host": host,
                    "subject": certificate.subject.rfc4514_string(),
                    "issuer": certificate.issuer.rfc4514_string(),
                    "valid_from": certificate.not_valid_before_utc.isoformat(),
                    "valid_until": certificate.not_valid_after_utc.isoformat(),
                    "san": san,
                    "serial_number": format(
                        certificate.serial_number, "X"
                    ),
                    "signature_algorithm": (
                        certificate.signature_hash_algorithm.name
                        if certificate.signature_hash_algorithm
                        else "Unknown"
                    ),
                    "public_key_type": key_type,
                    "public_key_size": key_size,
                    "status": "Success",
                    "error": None
                }

    except Exception as error:

        return {
            "host": host,
            "status": "Failed",
            "error": str(error)
        }
