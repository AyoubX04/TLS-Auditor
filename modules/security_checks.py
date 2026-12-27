
from datetime import datetime, timezone


def check_security(tls_result, cert_result):

    findings = []

    def add(issue, severity, details):
        findings.append({
            "issue": issue,
            "severity": severity,
            "details": details
        })

    # TLS connection
    if tls_result.get("status") == "Success":
        add(
            "TLS Connection",
            "Good",
            "The website accepted a TLS connection."
        )
    else:
        add(
            "TLS Connection",
            "High",
            tls_result.get("error", "TLS connection failed.")
        )
        return findings

    # TLS 1.3
    versions = tls_result.get("supported_versions", [])

    if "TLSv1.3" in versions:
        add("TLS 1.3 Support", "Good",
            "The server supports TLS 1.3.")
    else:
        add("TLS 1.3 Support", "Medium",
            "The server does not support TLS 1.3.")

    # TLS 1.2
    if "TLSv1.2" in versions:
        add("TLS 1.2 Support", "Good",
            "The server supports TLS 1.2.")
    else:
        add("TLS 1.2 Support", "Medium",
            "The server does not support TLS 1.2.")

    # Legacy TLS
    if "TLSv1.0" in versions or "TLSv1.1" in versions:
        add("Legacy TLS Protocols", "High",
            "The server supports an obsolete TLS protocol.")
    else:
        add("Legacy TLS Protocols", "Good",
            "TLS 1.0 and TLS 1.1 were not confirmed as supported.")

    # Certificate verification
    if tls_result.get("certificate_verified"):
        add("Certificate Verification", "Good",
            "The certificate chain and hostname were verified.")
    else:
        add("Certificate Verification", "High",
            "Certificate verification failed.")

    # Certificate information
    if cert_result.get("status") != "Success":
        add("Certificate Information", "High",
            cert_result.get("error", "Could not retrieve certificate."))
        return findings

    # Expiration
    expiration = datetime.fromisoformat(
        cert_result["valid_until"]
    )

    remaining_days = (
        expiration - datetime.now(timezone.utc)
    ).days

    if remaining_days < 0:
        add("Certificate Expiration", "High",
            "The certificate has expired.")
    elif remaining_days <= 30:
        add("Certificate Expiration", "Medium",
            f"The certificate expires in {remaining_days} days.")
    else:
        add("Certificate Expiration", "Good",
            f"The certificate has {remaining_days} days remaining.")

    # SAN
    san = cert_result.get("san", [])

    if san:
        add("Subject Alternative Names", "Good",
            f"Certificate contains {len(san)} DNS name(s).")
    else:
        add("Subject Alternative Names", "Medium",
            "No Subject Alternative Names were found.")

    # Signature algorithm
    algorithm = cert_result.get(
        "signature_algorithm", ""
    ).lower()

    if algorithm in ["md5", "sha1"]:
        add("Signature Algorithm", "High",
            f"Certificate uses weak {algorithm} hashing.")
    elif algorithm in ["sha256", "sha384", "sha512"]:
        add("Signature Algorithm", "Good",
            f"Certificate uses {algorithm}.")
    else:
        add("Signature Algorithm", "Unknown",
            f"Signature algorithm: {algorithm}")

    # Public key
    key_type = cert_result.get("public_key_type", "")
    key_size = cert_result.get("public_key_size", 0)

    if "EC" in key_type or "EllipticCurve" in key_type:
        if key_size >= 256:
            add("Public Key Size", "Good",
                f"ECC public key size is {key_size} bits.")
        else:
            add("Public Key Size", "High",
                f"ECC public key size is only {key_size} bits.")

    elif "RSA" in key_type:
        if key_size >= 2048:
            add("Public Key Size", "Good",
                f"RSA public key size is {key_size} bits.")
        else:
            add("Public Key Size", "High",
                f"RSA public key size is only {key_size} bits.")

    elif "DSA" in key_type:
        if key_size >= 2048:
            add("Public Key Size", "Good",
                f"DSA public key size is {key_size} bits.")
        else:
            add("Public Key Size", "High",
                f"DSA public key size is only {key_size} bits.")

    else:
        add("Public Key Size", "Unknown",
            f"Unrecognized public key type: {key_type}")

    return findings
