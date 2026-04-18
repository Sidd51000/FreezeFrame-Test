# atomic/process_control.py
import os
import signal
import psutil
from pathlib import Path

class ProcessControl:
    """
    Handles SIGSTOP, SIGCONT, SIGKILL for detected malware.
    """
    
    def freeze_process(self, pid: int) -> bool:
        """
        Freeze (suspend) process using SIGSTOP.
        Preserves RAM and forensic state.
        """
        try:
            os.kill(pid, signal.SIGSTOP)
            print(f"✓ Process {pid} frozen (SIGSTOP)")
            return True
        except ProcessLookupError:
            print(f"✗ Process {pid} not found")
            return False
        except PermissionError:
            print(f"✗ Insufficient permissions to freeze PID {pid}")
            return False
    
    def resume_process(self, pid: int) -> bool:
        """Resume a frozen process (false positive case)."""
        try:
            os.kill(pid, signal.SIGCONT)
            print(f"✓ Process {pid} resumed (SIGCONT)")
            return True
        except Exception as e:
            print(f"✗ Failed to resume: {e}")
            return False
    
    def terminate_process(self, pid: int) -> bool:
        """Permanently kill a confirmed threat."""
        try:
            os.kill(pid, signal.SIGKILL)
            print(f"✓ Process {pid} terminated (SIGKILL)")
            return True
        except Exception as e:
            print(f"✗ Failed to terminate: {e}")
            return False
    
    def get_process_state(self, pid: int) -> dict:
        """
        Get detailed process info for forensics.
        Reads from /proc/[pid]/status, /proc/[pid]/maps, etc.
        """
        try:
            proc = psutil.Process(pid)
            return {
                'pid': pid,
                'name': proc.name(),
                'status': proc.status(),  # 'sleeping', 'stopped', 'zombie', etc.
                'ppid': proc.ppid(),
                'cwd': proc.cwd(),
                # 'exe': proc.exe(),
                'memory_mb': proc.memory_info().rss / 1024 / 1024,
                'open_files': [f.path for f in proc.open_files()[:10]],  # First 10
                'net_connections': [str(c) for c in proc.net_connections()[:5]]
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            return {'error': str(e)}