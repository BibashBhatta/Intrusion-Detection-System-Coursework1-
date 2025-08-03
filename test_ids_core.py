# test_ids_core.py
import unittest
import time
from ids_core import IntrusionDetector

class TestIntrusionDetector(unittest.TestCase):
    def setUp(self):
        self.detector = IntrusionDetector(threshold=5, interval=10)

    def test_blacklist_detection(self):
        log_data = """
        Connected to 192.168.1.100
        Accessed malicious.com
        """
        alerts = self.detector.analyze_log(log_data)
        self.assertTrue(any("192.168.1.100" in alert for alert in alerts))
        self.assertTrue(any("malicious.com" in alert for alert in alerts))

    def test_no_blacklist(self):
        log_data = "Connection from 10.0.0.1"
        alerts = self.detector.analyze_log(log_data)
        self.assertEqual(alerts, [])

    def test_anomaly_detection(self):
        ip = "192.168.0.50"
        alert = None
        for _ in range(6):
            alert = self.detector.analyze_packet(ip)
            time.sleep(1)
        self.assertIsNotNone(alert)
        self.assertIn("Too many connections", alert)

if __name__ == "__main__":
    unittest.main()

