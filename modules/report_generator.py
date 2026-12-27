
import os
import json
from datetime import datetime


def generate_reports(results):

    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime(
        "%Y-%m-%d_%H-%M-%S"
    )

    json_file = f"reports/audit_report_{timestamp}.json"
    txt_file = f"reports/audit_report_{timestamp}.txt"

    # JSON report
    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4, ensure_ascii=False)

    # TXT report
    with open(txt_file, "w", encoding="utf-8") as file:

        file.write("TLS AUDITOR - SECURITY REPORT\n")
        file.write("=" * 60 + "\n")
        file.write(f"Date: {datetime.now()}\n\n")

        for result in results:

            file.write("-" * 60 + "\n")
            file.write(f"Website: {result['website']}\n")

            tls = result["tls"]
            cert = result["certificate"]

            file.write(f"TLS Status: {tls.get('status')}\n")
            file.write(f"TLS Version: {tls.get('tls_version')}\n")
            file.write(
                f"Supported Versions: {tls.get('supported_versions')}\n"
            )
            file.write(f"Cipher: {tls.get('cipher')}\n")
            file.write(
                f"Certificate Verified: {tls.get('certificate_verified')}\n"
            )

            file.write(
                f"Security Score: {result.get('score', 'N/A')}/100\n"
            )
            file.write(
                f"Rating: {result.get('rating', 'N/A')}\n\n"
            )

            file.write("CERTIFICATE INFORMATION\n")
            file.write(f"Subject: {cert.get('subject')}\n")
            file.write(f"Issuer: {cert.get('issuer')}\n")
            file.write(f"Valid From: {cert.get('valid_from')}\n")
            file.write(f"Valid Until: {cert.get('valid_until')}\n")
            file.write(
                f"Signature: {cert.get('signature_algorithm')}\n"
            )
            file.write(
                f"Public Key: {cert.get('public_key_type')} "
                f"({cert.get('public_key_size')} bits)\n"
            )
            file.write(f"SAN Count: {len(cert.get('san', []))}\n\n")

            file.write("SECURITY FINDINGS\n")

            for finding in result["findings"]:
                file.write(
                    f"[{finding['severity']}] "
                    f"{finding['issue']}: "
                    f"{finding['details']}\n"
                )

            file.write("\n")

    return json_file, txt_file
