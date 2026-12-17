
import pandas as pd


def load_logs(file_path):
    """Загружает журналы Suricata в DataFrame."""
    return pd.read_json(file_path, lines=True)


def analyze_logs(df):
    """Анализирует события и выявляет подозрительные IP."""

    alerts = df[df["event_type"] == "alert"]

    suspicious_ips = alerts["src_ip"].unique()

    dns_events = df[df["event_type"] == "dns"]

    dns_counts = dns_events["src_ip"].value_counts()

    frequent_dns_ips = dns_counts[dns_counts > 20].index

    all_suspicious_ips = set(suspicious_ips) | set(frequent_dns_ips)

    return all_suspicious_ips, dns_counts
