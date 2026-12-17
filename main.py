
import os
import json
import matplotlib.pyplot as plt

from analyzer import load_logs, analyze_logs
from virustotal import check_ip_virustotal


def main():
    # Получаем API-ключ
    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        print("Ошибка: API-ключ не найден!")
        return

    # Создаём папки для результатов
    os.makedirs("security_monitoring/reports", exist_ok=True)

    # Загружаем журналы
    df = load_logs("security_monitoring/data/eve.json")

    # Анализируем события
    suspicious_ips, dns_counts = analyze_logs(df)

    print("Количество событий:", len(df))
    print("Подозрительные IP:", suspicious_ips)

    # Проверяем IP через VirusTotal
    threats = []

    for ip in suspicious_ips:
        result = check_ip_virustotal(ip, api_key)

        if result is not None:
            threat = {
                "ip": ip,
                **result
            }

            threats.append(threat)

    # Реагирование на угрозы
    blocked_ips = []

    for threat in threats:
        ip = threat["ip"]

        if threat["malicious"] > 0 or threat["suspicious"] > 0:
            print(f"ОПАСНОСТЬ! Обнаружена угроза: {ip}")
            print(f"Имитация блокировки IP: {ip}")
            blocked_ips.append(ip)
        else:
            print(f"Предупреждение: {ip} подозрителен по данным Suricata.")

    # Формирование JSON-отчёта
    report = {
        "total_events": len(df),
        "suspicious_ips": list(suspicious_ips),
        "threats": threats,
        "blocked_ips": blocked_ips
    }

    with open(
        "security_monitoring/reports/threat_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    # Построение графика
    plt.figure(figsize=(10, 5))
    dns_counts.plot(kind="bar")

    plt.title("Количество DNS-запросов по IP-адресам")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество DNS-запросов")

    plt.xticks(rotation=45)
    plt.tight_layout()

    plt.savefig(
        "security_monitoring/reports/dns_activity.png",
        dpi=300
    )

    plt.show()

    print("JSON-отчёт создан!")
    print("График сохранён!")
    print("Работа программы завершена.")


if __name__ == "__main__":
    main()
