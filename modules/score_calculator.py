
def calculate_score(findings):

    score = 100

    penalties = {
        "High": 30,
        "Medium": 15,
        "Low": 5,
        "Unknown": 10,
        "Good": 0
    }

    for finding in findings:
        severity = finding.get("severity", "Unknown")
        score -= penalties.get(severity, 10)

    return max(0, score)


def get_rating(score):

    if score >= 90:
        return "Excellent"

    elif score >= 75:
        return "Good"

    elif score >= 50:
        return "Needs Improvement"

    else:
        return "Poor"
