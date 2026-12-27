
import socket
import ssl
import certifi


def test_tls_version(host, version, timeout=8):
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        context.minimum_version = version
        context.maximum_version = version

        with socket.create_connection(
            (host, 443), timeout=timeout
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=host
            ) as tls_socket:
                return True

    except (ssl.SSLError, OSError, ValueError):
        return False


def scan_tls(host, port=443, timeout=8):

    result = {
        "host": host,
        "port": port,
        "tls_version": None,
        "cipher": None,
        "certificate_verified": False,
        "supported_versions": [],
        "status": "Failed",
        "error": None
    }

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

                result["tls_version"] = tls_socket.version()
                result["cipher"] = tls_socket.cipher()[0]
                result["certificate_verified"] = True
                result["status"] = "Success"

        versions = [
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3)
        ]

        for name, version in versions:
            if test_tls_version(host, version, timeout):
                result["supported_versions"].append(name)

    except Exception as error:
        result["error"] = str(error)

    return result
