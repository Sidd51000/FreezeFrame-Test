import os
import sys
import json
import time
import collections

BURST_THRESHOLD = 20
BURST_WINDOW = 5.0
recent_writes = collections.defaultdict(list)
recent_renames = collections.defaultdict(list)

# Lineage caching
analyzed_pids = set()
lineage_cache = {}

# Self-Immunity (EDR should never freeze itself)
SAFE_PIDS = {os.getpid(), os.getppid()}

# Ignore common developer tools (prevents IDE from being frozen)
DEVELOPER_WHITELIST = {"node", "code", "vscode-server", "sh", "dash", "bash", "gcc", "git"}

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

HONEY_DIR = os.path.join(BASE_DIR, "demo", "vault", "ff_honey")

HONEY_PATHS = [
    os.path.join(HONEY_DIR, "passwords.txt"),
    os.path.join(HONEY_DIR, "backup_keys.txt"),
    os.path.join(HONEY_DIR, "financial_report_2024.docx"),
    os.path.join(HONEY_DIR, "credentials.csv"),
    os.path.join(HONEY_DIR, "private_notes.txt"),
    os.path.join(HONEY_DIR, "company_secrets.pdf"),
]

def normalize_path(p: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.normpath(p)))

HONEY_REALPATHS = {normalize_path(p) for p in HONEY_PATHS}

def freeze_and_log(pid: int, event_type: str, details: str, threat_score: float, entropy: float = None, chi_square: float = None):
    # Append lineage context if available
    if pid in lineage_cache:
        details = f"{details}\nLineage: {lineage_cache[pid]}"
        
    try:
        from atomic import ProcessControl
        pc = ProcessControl()
        state = pc.get_process_state(pid)
        state_str = json.dumps(state) if isinstance(state, dict) else str(state)
        process_name = state.get('name', 'Unknown') if isinstance(state, dict) else 'Unknown'
        ppid = state.get('ppid', -1) if isinstance(state, dict) else -1
        
        # Freeze the process
        success = pc.freeze_process(pid)
        action_taken = "SIGSTOP" if success else "FAILED_TO_FREEZE"
        
        from forensics.database import get_connection
        import datetime
        conn = get_connection()
        cursor = conn.cursor()
        timestamp = datetime.datetime.now().isoformat()
        
        cursor.execute("""
            INSERT INTO frozen_processes (timestamp, pid, process_name, ppid, threat_score, detection_method, action_taken, process_state, suspicious)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, pid, process_name, ppid, threat_score, event_type, action_taken, state_str, 1))
        
        cursor.execute("""
            INSERT INTO threat_events (timestamp, pid, event_type, details, suspicious, entropy, chi_square)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, pid, event_type, details, 1, entropy, chi_square))
        
        conn.commit()
        conn.close()
        print(f"Process {pid} frozen and logged to DB.")
    except Exception as e:
        print(f"Error during freeze/logging: {e}")

def process_event(event_path, pid, mask_type):
    # EDR Self-Immunity
    if pid in SAFE_PIDS:
        return False
        
    proc_name = get_process_name(pid)
    if proc_name in DEVELOPER_WHITELIST:
        return False

    # --- Lineage Analysis ---
    if pid not in analyzed_pids:
        analyzed_pids.add(pid)
        try:
            from lineage import analyze, format_chain
            res = analyze(pid)
            lineage_cache[pid] = res["reason"]
            
            if res["suspicious"]:
                print(f"SUSPICIOUS LINEAGE DETECTED for PID {pid}!")
                print(format_chain(res["chain"]))
                freeze_and_log(pid, "suspicious_lineage", "Process frozen due to suspicious lineage parentage", res["score"])
        except Exception as e:
            print(f"Error analyzing lineage: {e}")

    event_real = normalize_path(event_path)
    is_honey = event_real in HONEY_REALPATHS

    if mask_type == "close_write":
        now = time.time()
        recent_writes[pid].append(now)
        recent_writes[pid] = [t for t in recent_writes[pid] if now - t <= BURST_WINDOW]
        
        if len(recent_writes[pid]) >= BURST_THRESHOLD:
            print(f"RANSOMWARE SUSPECTED: Write burst detected ({len(recent_writes[pid])} writes in {BURST_WINDOW}s)!")
            freeze_and_log(pid, "burst_write", "Process frozen due to rapid mass file modification", 8.0)
            recent_writes[pid].clear()

    if mask_type == "renamed":
        now = time.time()
        recent_renames[pid].append(now)
        recent_renames[pid] = [t for t in recent_renames[pid] if now - t <= BURST_WINDOW]
        
        # Ransomware renames lots of files, typically 10 is enough for an alert
        if len(recent_renames[pid]) >= 10:
            print(f"RANSOMWARE SUSPECTED: Rename burst detected ({len(recent_renames[pid])} renames in {BURST_WINDOW}s)!")
            freeze_and_log(pid, "burst_rename", "Process frozen due to rapid mass file renaming", 8.5)
            recent_renames[pid].clear()

    # Evaluate any file that is written to (for Ransomware encryption detection)
    MONITORED_PREFIXES = [
        "/home/sidd/testing_Copy/demo/vault/ff_honey",
        "/tmp/ransomware_demo_sandbox",
    ]

    def should_analyze(path: str) -> bool:
        return any(path.startswith(p + "/") or path == p for p in MONITORED_PREFIXES)
        
    if mask_type == "close_write" and os.path.exists(event_real) and os.path.isfile(event_real) and should_analyze(event_real):
        try:
            with open(event_real, "rb") as f:
                data = f.read(1024 * 1024)
            if len(data) > 256:
                from entropy import shannon_entropy
                from chi_square import chi_square_uniform_bytes
                ent = shannon_entropy(data)
                chi2 = chi_square_uniform_bytes(data)
                
                print(f"Evaluated {event_path} -> Entropy: {ent:.4f}, Chi-Square: {chi2:.4f}")
                
                # Determine if it is suspicious
                is_suspicious = 1 if (ent > 7.5 and chi2 < 400) else 0
                
                # Log EVERY evaluation to the DB so we have a record of normal vs suspicious files
                try:
                    from forensics.database import get_connection
                    import datetime
                    conn = get_connection()
                    cursor = conn.cursor()
                    timestamp = datetime.datetime.now().isoformat()
                    cursor.execute("""
                        INSERT INTO threat_events (timestamp, pid, process_name, event_type, details, suspicious, entropy, chi_square)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, (timestamp, pid, get_process_name(pid), "file_evaluation", f"Evaluated file: {event_path}", is_suspicious, ent, chi2))
                    conn.commit()
                    conn.close()
                except Exception as e:
                    print(f"Error logging evaluation to DB: {e}")
                
                if is_suspicious == 1:
                    print(f"RANSOMWARE SUSPECTED: Encrypted file detected!")
                    print(f"PID: {pid}")
                    print(f"FILE: {event_path}")
                    print(f"Entropy: {ent:.4f}, Chi-Square: {chi2:.4f}")
                    
                    # We pass None for entropy/chi_square here so we don't duplicate the column data in a second threat_event
                    freeze_and_log(pid, "process_frozen", f"Process frozen due to ransomware behavior", 9.5)
        except Exception as e:
            print(f"Error during ransomware evaluation: {e}")

    if is_honey:
        print("HONEYFILE ACCESSED!!")
        print("PID:", pid)
        print("EVENT:", mask_type)
        print("FILE:", event_path)
        
        try:
            from forensics.database import get_connection
            import datetime
            conn = get_connection()
            cursor = conn.cursor()
            timestamp = datetime.datetime.now().isoformat()
            cursor.execute("""
                INSERT INTO threat_events (timestamp, pid, event_type, details, suspicious, entropy, chi_square)
                VALUES (?, ?, ?, ?, ?, NULL, NULL)
            """, (timestamp, pid, mask_type, f"Honeyfile accessed: {event_path}", 1))
            conn.commit()
            conn.close()
            print("Logged threat event to DB (No freeze).")
        except Exception as e:
            print(f"Error logging to DB: {e}")
            
        return True
 
    return False

def get_process_name(pid):
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except Exception:
        return f"Unknown ({pid})"
