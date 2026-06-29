import string
import secrets
import hashlib
import requests

class PasswordBreachChecker:
    def __init__(self):
        self.password_api_url = (
            "https://api.pwnedpasswords.com/range/"
        )

    def check_password_breach(self, password):
        """
        Uses HaveIBeenPwned k-Anonymity API.
        Returns: (is_breached, breach_count)
        """
        if not password:
            return False, 0

        sha1_hash = hashlib.sha1(
            password.encode("utf-8")
        ).hexdigest().upper()

        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        try:
            response = requests.get(
                f"{self.password_api_url}{prefix}",
                timeout=5
            )

            if response.status_code == 200:
                for line in response.text.splitlines():
                    returned_suffix, count_str = line.split(":")

                    if returned_suffix == suffix:
                        return True, int(count_str)

        except requests.RequestException:
            raise ConnectionError(
                "Global cloud repository is unreachable."
            )

        return False, 0

    def generate_smart_alternative(self, password):
        """
        Generates a stronger alternative password.
        """
        if not password:
            return ""

        mutated = (
            password[0].upper() + password[1:]
            if len(password) > 0
            else password
        )

        substitutions = {
            'a': '@',
            's': '$',
            'i': '!',
            'o': '0',
            'e': '3'
        }

        mutated = "".join(
            substitutions.get(c.lower(), c)
            for c in mutated
        )

        prefix = secrets.choice(
            ["#", "!", "X_"]
        )

        suffix = (
            "".join(
                secrets.choice(string.digits)
                for _ in range(3)
            )
            + "!"
        )

        suggestion = f"{prefix}{mutated}{suffix}"

        return (
            suggestion
            if len(suggestion) >= 14
            else suggestion + "🛡️"
        )