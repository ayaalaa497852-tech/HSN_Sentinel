"""Build data/samples/demo_scenario.csv: a SYNTHETIC attack story for the live demo.

Flow measurements are copied from the development sample (itself synthetic). IP addresses
and timestamps are invented (attackers use RFC 5737 documentation ranges). It demonstrates
how the agents work together; it is not evidence of detection accuracy.
"""
import csv
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent / "samples"
SERVER, ATTACKER, FLOODER = "192.168.10.50", "203.0.113.50", "198.51.100.7"
FIELDS = ["Timestamp", "Source IP", "Destination IP", "Protocol", "Destination Port", "Flow Duration",
          "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label", "User", "Host"]


def build():
    with open(HERE / "cicids2017_sample.csv", newline="", encoding="utf-8") as handle:
        pool = list(csv.DictReader(handle))
    start = datetime(2026, 12, 15, 10, 0, 0)
    out = []

    def add(labels, count, at_second, step, src, dst, user="", host=""):
        rows = [r for r in pool if r["Label"] in labels]
        for i in range(count):
            row = rows[i % len(rows)]
            stamp = start + timedelta(seconds=at_second + i * step)
            out.append({**{k: row.get(k, "") for k in FIELDS}, "Timestamp": stamp.strftime("%Y-%m-%d %H:%M:%S"),
                        "Source IP": src(i) if callable(src) else src, "Destination IP": dst, "Protocol": "TCP", "User": user, "Host": host})

    add({"BENIGN"}, 30, 0, 80, lambda i: f"192.168.10.{11 + i % 4}", SERVER)
    add({"PortScan"}, 8, 300, 5, ATTACKER, SERVER)
    add({"SSH-Patator"}, 8, 420, 15, ATTACKER, SERVER, user="admin", host="web-srv-01")
    add({"Infiltration"}, 3, 600, 40, ATTACKER, SERVER, user="admin", host="web-srv-01")
    add({"Heartbleed"}, 4, 780, 30, SERVER, ATTACKER, host="web-srv-01")
    add({"DoS Hulk", "DDoS"}, 12, 1500, 4, FLOODER, SERVER)
    out.sort(key=lambda r: r["Timestamp"])
    target = HERE / "demo_scenario.csv"
    with open(target, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(out)
    return target, len(out)


if __name__ == "__main__":
    print(build())
