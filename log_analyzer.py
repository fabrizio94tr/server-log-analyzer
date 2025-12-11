import re
import sys
from collections import Counter
import argparse

# Regex for standard Apache/Nginx combined log format
LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+) - - \[(?P<date>.*?)\] "(?P<request>.*?)" (?P<status>\d+) (?P<size>\d+|-) "(?P<referrer>.*?)" "(?P<ua>.*?)"'
)

class LogAnalyzer:
    def __init__(self, filepath):
        self.filepath = filepath
        self.stats = {
            'total_requests': 0,
            'ips': Counter(),
            'status_codes': Counter(),
            'urls': Counter(),
            'bots': 0
        }

    def analyze(self):
        print(f"Reading log file: {self.filepath}...")
        try:
            with open(self.filepath, 'r') as f:
                for line in f:
                    match = LOG_PATTERN.match(line)
                    if match:
                        self.stats['total_requests'] += 1
                        data = match.groupdict()
                        
                        self.stats['ips'][data['ip']] += 1
                        self.stats['status_codes'][data['status']] += 1
                        
                        # Simple bot detection
                        if 'bot' in data['ua'].lower() or 'spider' in data['ua'].lower() or 'crawler' in data['ua'].lower():
                            self.stats['bots'] += 1
                        
                        # Extract URL from request
                        try:
                            url = data['request'].split()[1]
                            self.stats['urls'][url] += 1
                        except IndexError:
                            pass
                            
        except FileNotFoundError:
            print("Error: File not found.")
            sys.exit(1)

    def print_report(self):
        print("\n" + "="*40)
        print(" SERVER LOG ANALYSIS REPORT")
        print("="*40)
        print(f"Total Requests: {self.stats['total_requests']}")
        print(f"Bot Traffic:    {self.stats['bots']} requests")
        
        print("\nTOP 5 IP ADDRESSES:")
        for ip, count in self.stats['ips'].most_common(5):
            print(f"- {ip}: {count}")

        print("\nSTATUS CODES:")
        for code, count in self.stats['status_codes'].most_common():
            print(f"- {code}: {count}")
            
        print("\nTOP 5 REQUESTED URLS:")
        for url, count in self.stats['urls'].most_common(5):
            print(f"- {url}: {count}")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
        analyzer = LogAnalyzer(log_file)
        analyzer.analyze()
        analyzer.print_report()
    else:
        print("Usage: python log_analyzer.py <path_to_access.log>")
