import os
import sys
import time
import shutil
import random
import string
import tempfile
import subprocess, random
from pathlib import Path

SANDBOX_NAME = "ransomware_demo_sandbox"
HONEYFILE_NAME = "passwords.txt"
DEFAULT_NUM_FILES = 20
DEFAULT_FILE_SIZE = 4096  # bytes
RENAME_BURST_COUNT = 10

TARGET_NAMES = [
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.passwords.txt",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.backup_keys.txt",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.financial_report_2024.docx",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.credentials.csv",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.private_notes.txt",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/.company_secrets.pdf",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/resume.pdf",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/class_notes.docx",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/project.docx",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/Work_exp.pdf",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/assignment.docx",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/To_Do.txt",
    "/home/sidd/testing_Copy/demo/vault/ff_honey/meeting_notes.docx"
]

def rand_name(n=12):
    return ''.join(random.choice(string.ascii_lowercase) for _ in range(n))

def write_entropy_file(path: Path, size: int):
    # high-entropy test data (random bytes)
    with open(path, "wb") as f:
        f.write(os.urandom(size))

def touch_honeyfile(root: Path):
    # Touch the real honeyfile monitored by fanotify
    honey = Path(TARGET_NAMES[random.randint(0, len(TARGET_NAMES) - 1)])
    if not honey.parent.exists():
        honey.parent.mkdir(parents=True, exist_ok=True)
    if not honey.exists():
        honey.write_text("This is a honeyfile. Access should be detected.\n")
    
    # read + append to simulate suspicious access
    _ = honey.read_text()
    with honey.open("a") as f:
        f.write("Touched by demo simulator.\n")
        
    # Create a simulated encrypted file in the same vault to trigger our new entropy detector!
    encrypted_file = Path("/home/sidd/testing_Copy/demo/vault/ff_honey/important_data.locked")
    print(f"[demo] Creating encrypted file at {encrypted_file} to trigger ransomware detection...")
    write_entropy_file(encrypted_file, 4096)  # Write 4KB of random data

def mass_modify(root: Path, iterations: int = 3):
    files = list(root.glob("*"))
    for _ in range(iterations):
        for p in files:
            if p.is_file():
                # append small data to show many writes quickly
                with p.open("ab") as f:
                    f.write(b"\x00\x01\x02\x03")

def spawn_lineage(depth: int, root: Path):
    # Spawn child -> grandchild processes to exercise lineage detection.
    if depth <= 0:
        return
    args = [sys.executable, __file__, "--child", str(depth - 1), str(root)]
    subprocess.Popen(args)

def child_mode(depth: int, root: Path):
    # Do a small action, then spawn next generation
    time.sleep(0.5)
    # touch_honeyfile(root)
    if depth > 0:
        spawn_lineage(depth, root)
        
def create_many_files(base: Path, num_files: int, size: int):
    for i in range(num_files):
        p = base / f"test_file_{i}_{rand_name(4)}.txt"
        with p.open("wb") as f:
            f.write(os.urandom(size))

def rename_burst(base: Path, count: int):
    files = [f for f in base.glob("*") if f.is_file()]
    for i, p in enumerate(files[:count]):
        new_p = p.with_suffix(".locked")
        p.rename(new_p)

time.sleep(1)
def main():
    # Sandbox location
    base = Path(tempfile.gettempdir()) / SANDBOX_NAME
    if base.exists():
        shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)

    num_files = DEFAULT_NUM_FILES
    size = DEFAULT_FILE_SIZE

    print(f"[demo] sandbox: {base}")
    print("[demo] creating files...")
    create_many_files(base, num_files, size)

    print("[demo] mass modify (many writes)...")
    mass_modify(base, iterations=3)

    print("[demo] rename/extension burst...")
    rename_burst(base, RENAME_BURST_COUNT)

    print("[demo] honeyfile tripwire...")
    touch_honeyfile(base)

    print("[demo] spawn lineage (parent/child/grandchild)...")
    spawn_lineage(depth=2, root=base)

    print("[demo] done. sandbox content remains at:", base)
    
    print("[demo] Sleeping for 10 seconds to simulate a long-running process and allow the EDR to freeze us...")
    time.sleep(10)

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--child":
        depth = int(sys.argv[2])
        root = Path(sys.argv[3])
        child_mode(depth, root)
    else:
        main()