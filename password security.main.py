import math
import re
import string


COMMON_PASSWORDS = {
    "password",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "password123",
    "admin",
    "letmein",
    "welcome",
    "iloveyou"
}


def character_pool_size(password):
    pool = 0

    if any(c.islower() for c in password):
        pool += 26

    if any(c.isupper() for c in password):
        pool += 26

    if any(c.isdigit() for c in password):
        pool += 10

    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)

    return pool


def calculate_entropy(password):
    pool = character_pool_size(password)

    if pool == 0:
        return 0

    return len(password) * math.log2(pool)


def has_repeated_characters(password):
    return bool(
        re.search(r"(.)\1\1", password)
    )


def has_sequential_numbers(password):
    sequences = [
        "0123456789",
        "1234567890",
        "9876543210"
    ]

    for sequence in sequences:
        for i in range(len(sequence) - 2):
            part = sequence[i:i + 3]

            if part in password:
                return True

    return False


def has_sequential_letters(password):
    alphabet = "abcdefghijklmnopqrstuvwxyz"

    lower_password = password.lower()

    for i in range(len(alphabet) - 2):
        part = alphabet[i:i + 3]

        if part in lower_password:
            return True

    return False


def password_score(password):
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Password is too short")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add lowercase letters")

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add uppercase letters")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add numbers")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("Add special characters")

    if password.lower() in COMMON_PASSWORDS:
        score -= 3
        feedback.append("This is a commonly used password")

    if has_repeated_characters(password):
        score -= 1
        feedback.append("Avoid repeated characters")

    if has_sequential_numbers(password):
        score -= 1
        feedback.append("Avoid number sequences")

    if has_sequential_letters(password):
        score -= 1
        feedback.append("Avoid letter sequences")

    score = max(score, 0)

    return score, feedback


def strength_label(score):
    if score <= 2:
        return "Weak"

    if score <= 4:
        return "Moderate"

    if score <= 6:
        return "Strong"

    return "Very Strong"


def analyze_password(password):
    score, feedback = password_score(password)
    entropy = calculate_entropy(password)

    print("\nPassword Security Report")
    print("-" * 40)

    print(f"Length: {len(password)}")
    print(f"Strength: {strength_label(score)}")
    print(f"Score: {score}")
    print(f"Estimated entropy: {entropy:.2f} bits")

    print("\nCharacter checks")

    print(
        "Lowercase:",
        "Yes" if any(c.islower() for c in password) else "No"
    )

    print(
        "Uppercase:",
        "Yes" if any(c.isupper() for c in password) else "No"
    )

    print(
        "Numbers:",
        "Yes" if any(c.isdigit() for c in password) else "No"
    )

    print(
        "Special characters:",
        "Yes" if any(c in string.punctuation for c in password) else "No"
    )

    print("\nPattern checks")

    print(
        "Repeated characters:",
        "Detected" if has_repeated_characters(password) else "Not detected"
    )

    print(
        "Sequential numbers:",
        "Detected" if has_sequential_numbers(password) else "Not detected"
    )

    print(
        "Sequential letters:",
        "Detected" if has_sequential_letters(password) else "Not detected"
    )

    if feedback:
        print("\nSuggestions")

        for item in feedback:
            print("-", item)
    else:
        print("\nNo major weaknesses detected")


def main():
    print("Password Security Analyzer")
    print()

    password = input(
        "Enter a password to analyze: "
    )

    if not password:
        print("Password cannot be empty")
        return

    analyze_password(password)


if __name__ == "__main__":
    main()