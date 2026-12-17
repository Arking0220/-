import os
import json
import matplotlib.pyplot as plt
from dotenv import load_dotenv

from analyzer import load_logs, analyze_logs
from virustotal import check_ip_virustotal

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

def send_telegram_test(message: str):
    """Имитация отправки уведомления в тг"""
    print("\n" + "=" * 50)
    print("[TELEGRAM TEST] Отправка умедомления:")
    print(message)
    print("=" * 50 + "\n")

def main():
    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        print("Ошибка: API-ключ не найден! Проверьте файл .env")
        return

    reports_dir = os.path.join(BASE_DIR, "reports")
    os.makedirs(reports_dir, exist_ok=True)

    log_path = os.path.join(BASE_DIR, "data", "eve.json")
    print(f"[*] Загрузка логов: {log_path}")
    df = load_logs(log_path)

    suspicious_ips, dns_counts = analyze_logs(df)

    print("Количество событий:", len(df))
    print("Подозрительные IP:", suspicious_ips)

    threats = []

    for ip in suspicious_ips:
        result = check_ip_virustotal(ip, api_key)

        if result is not None:
            threat = {
                "ip": ip,
                **result
            }
            threats.append(threat)

    blocked_ips = []

    for threat in threats:
        ip = threat["ip"]

        if threat["malicious"] > 0 or threat["suspicious"] > 0:
            print(f"ОПАСНОСТЬ! Обнаружена угроза: {ip}")
            print(f"Имитация блокировки IP: {ip}")
            blocked_ips.append(ip)
        else:
            print(f"Предупреждение: {ip} подозрителен по данным Suricata.")

    if blocked_ips:
        msg = f" Обнаружено {len(blocked_ips)} опасных IP:\n" + "\n".join(f"* {ip}" for ip in blocked_ips)
        send_telegram_test(msg)

    report = {
        "total_events": len(df),
        "suspicious_ips": list(suspicious_ips),
        "threats": threats,
        "blocked_ips": blocked_ips
    }

    report_path = os.path.join(reports_dir, "threat_report.json")
    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)
    print(f"[+] JSON-отчёт создан: {report_path}")

    plt.figure(figsize=(10, 5))
    dns_counts.plot(kind="bar")

    plt.title("Количество DNS-запросов по IP-адресам")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество DNS-запросов")

    plt.xticks(rotation=45)
    plt.tight_layout()

    chart_path = os.path.join(reports_dir, "dns_activity.png")
    plt.savefig(chart_path, dpi=300)
    plt.close()
    print(f"[+] График сохранён: {chart_path}")

    print("Работа программы завершена.")


if __name__ == "__main__":
    main()