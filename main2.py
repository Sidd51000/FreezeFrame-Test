import subprocess
import time
import sys
import os

# Initialize database
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from forensics.database import init_db

print("\n[*] Initializing database...")
init_db()

gen = subprocess.Popen(["python3", "honeyfile_generator.py"], cwd="core")

gen.wait()

print("\n[*] Starting fanotify engine...")
logic = subprocess.Popen(["python3", "Logic.py"], cwd="core")

print("\n[*] Freezeframe running...\n")
print("[*] Press Ctrl+C to stop\n")

try:
    while True:
        time.sleep(5)
except KeyboardInterrupt:
    print("\nStopping Freezeframe...")
    logic.kill()