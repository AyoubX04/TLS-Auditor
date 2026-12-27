
from modules.tls_scanner import scan_tls
from modules.certificate import get_certificate_info
from modules.security_checks import check_security
from modules.score_calculator import calculate_score, get_rating
from modules.report_generator import generate_reports


def load_websites():

    try:
        with open("websites.txt", "r", encoding="utf-8") as file:
            websites = [
                line.strip()
                for line in file
                if line.strip()
            ]

        return websites

    except FileNotFoundError:
        print("websites.txt was not found.")
        return []


def main():

    websites = load_websites()

    if not websites:
        print("No websites to scan.")
        return

    results = []

    print("\nTLS AUDITOR - SECURITY SCAN")
    print("=" * 50)

    for website in websites:

        print(f"\nScanning: {website}")

        tls_result = scan_tls(website)
        cert_result = get_certificate_info(website)

        findings = check_security(
            tls_result,
            cert_result
        )

        score = calculate_score(findings)
        rating = get_rating(score)

        result = {
            "website": website,
            "tls": tls_result,
            "certificate": cert_result,
            "findings": findings,
            "score": score,
            "rating": rating
        }

        results.append(result)

        print("TLS status:", tls_result["status"])
        print("TLS version:", tls_result["tls_version"])
        print("Supported versions:", tls_result["supported_versions"])
        print("Certificate verified:", tls_result["certificate_verified"])
        print("Score:", score, "/ 100")
        print("Rating:", rating)

        print("\nSecurity findings:")

        for finding in findings:
            print(
                f"[{finding['severity']}] "
                f"{finding['issue']}: "
                f"{finding['details']}"
            )

    json_file, txt_file = generate_reports(results)

    print("\n" + "=" * 50)
    print("AUDIT COMPLETED")
    print("JSON report:", json_file)
    print("TXT report:", txt_file)


if __name__ == "__main__":
    main()
