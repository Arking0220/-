
import requests


def check_ip_virustotal(ip, api_key):
    """Проверяет IP-адрес через VirusTotal API."""

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=30
        )

        print(f"Код ответа для {ip}: {response.status_code}")

        if response.status_code == 200:
            data = response.json()

            stats = data["data"]["attributes"]["last_analysis_stats"]

            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }

        return None

    except requests.RequestException as error:
        print(f"Ошибка запроса для {ip}: {error}")
        return None
