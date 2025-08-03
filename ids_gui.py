# ids_gui.py
import tkinter as tk
from tkinter import filedialog, messagebox
from ids_core import IntrusionDetector
import matplotlib.pyplot as plt
from collections import Counter

class IDSApp:
    def __init__(self, root):
        self.detector = IntrusionDetector()
        self.alerts = []
        self.root = root
        self.root.title("Intrusion Detection System - Log Scanner")

        tk.Label(root, text="📂 Choose a log file to analyze for intrusions").pack(pady=10)
        tk.Button(root, text="Browse File", command=self.browse_file).pack(pady=5)

        self.result_box = tk.Text(root, height=20, width=100)
        self.result_box.pack(padx=10, pady=10)

        tk.Button(root, text="📊 Show Threat Chart", command=self.show_chart).pack(pady=10)

    def browse_file(self):
        file_path = filedialog.askopenfilename(filetypes=[("Text files", "*.txt")])
        if not file_path:
            return
        try:
            with open(file_path, 'r') as file:
                log_data = file.read()
            self.alerts = self.detector.analyze_log(log_data)
            self.result_box.delete(1.0, tk.END)
            if self.alerts:
                for alert in self.alerts:
                    self.result_box.insert(tk.END, alert + "\n")
            else:
                self.result_box.insert(tk.END, "✅ No intrusions detected.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read file: {e}")

    def show_chart(self):
        if not self.alerts:
            messagebox.showinfo("Info", "No intrusion data available. Analyze a file first.")
            return

        # Count threats by source
        threat_sources = []
        for alert in self.alerts:
            for entry in self.detector.blacklist:
                if entry in alert:
                    threat_sources.append(entry)

        if not threat_sources:
            messagebox.showinfo("Info", "No blacklist-based threats to chart.")
            return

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

if __name__ == "__main__":
    root = tk.Tk()
    app = IDSApp(root)
    root.mainloop()
