
import pandas as pd


def load_logs(file_path):
    """Загружает журналы Suricata в DataFrame."""
    return pd.read_json(file_path, lines=True)


def analyze_logs(df):
    """Анализирует события и выявляет подозрительные IP."""

    # Получаем события типа alert
    alerts = df[df["event_type"] == "alert"]

    # Извлекаем подозрительные IP
    suspicious_ips = alerts["src_ip"].unique()

    # Отбираем DNS-события
    dns_events = df[df["event_type"] == "dns"]

    # Подсчитываем DNS-запросы по IP
    dns_counts = dns_events["src_ip"].value_counts()

    # Находим IP с количеством запросов больше 20
    frequent_dns_ips = dns_counts[dns_counts > 20].index

    # Объединяем результаты
    all_suspicious_ips = set(suspicious_ips) | set(frequent_dns_ips)

    return all_suspicious_ips, dns_counts
