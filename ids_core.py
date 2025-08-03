# ids_core.py
import re
import time
from collections import defaultdict, Counter
import matplotlib.pyplot as plt

class IntrusionDetector:
    def __init__(self, blacklist=None, threshold=20, interval=60):
        self.blacklist = blacklist if blacklist else ["malicious.com", "192.168.1.100"]
        self.connection_log = defaultdict(list)
        self.threshold = threshold
        self.interval = interval

    def analyze_log(self, log_data):
        alerts = []
        for line in log_data.splitlines():
            for entry in self.blacklist:
                if re.search(re.escape(entry), line):
                    alerts.append(f"[BLACKLIST] {entry} detected in line: {line}")
        return alerts

    def analyze_packet(self, src_ip):
        current_time = time.time()
        self.connection_log[src_ip].append(current_time)
        self.connection_log[src_ip] = [t for t in self.connection_log[src_ip] if current_time - t <= self.interval]
        if len(self.connection_log[src_ip]) > self.threshold:
            return f"[ANOMALY] Too many connections from {src_ip} in {self.interval}s"
        return None

    def generate_threat_chart(self, alerts):
        if not alerts:
            print("No threats to chart.")
            return

        threat_sources = []

        for alert in alerts:
            for entry in self.blacklist:
                if entry in alert:
                    threat_sources.append(entry)

        counts = Counter(threat_sources)
        labels = list(counts.keys())
        values = list(counts.values())

        plt.figure(figsize=(8, 5))
        plt.bar(labels, values, color='darkred')
        plt.title("🔐 Detected Intrusions by Source")
        plt.xlabel("Threat Source")
        plt.ylabel("Count")
        plt.tight_layout()
        plt.show()

# ✅ Run this directly
if __name__ == "__main__":
    detector = IntrusionDetector()
    sample_log = """
    Connection from 192.168.1.100
    Accessed malicious.com
    Accessed malicious.com
    Login from 10.0.0.1
    Connection from 192.168.1.100
    """
    results = detector.analyze_log(sample_log)

    print("=== Intrusion Detection Results ===")
    for r in results:
        print(r)

    # 🔥 Show threat chart
    detector.generate_threat_chart(results)
