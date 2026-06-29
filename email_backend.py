import requests

class EmailBreachChecker:
    def __init__(self):
        # Public LeakCheck lookup
        self.email_api_url = "https://leakcheck.io/api/public?check="

    def check_email_breach(self, email):
        """
        Checks if an email appears in public data breaches.
        Returns a list of breach sources.
        """
        if not email or "@" not in email:
            return []

        try:
            response = requests.get(
                f"{self.email_api_url}{email}",
                timeout=6
            )

            if response.status_code == 200:
                data = response.json()

                if data.get("success") and "sources" in data:
                    return [
                        source.get("name", "Unknown Leak")
                        for source in data["sources"]
                    ]

        except requests.RequestException:
            raise ConnectionError(
                "Global identity registries are offline."
            )

        return []