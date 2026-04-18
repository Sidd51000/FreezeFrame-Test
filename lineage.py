import os

SUSPICIOUS_PARENTS = {
    "firefox", "chrome", "chromium", "brave", "opera",  # browsers
    "curl", "wget", "aria2c", "axel",                    # downloaders
    "python3", "python", "ruby", "perl", "php",  # interpreters
    "bash" , "zsh", "dash", "ksh",                  # shells
    "nc", "ncat", "netcat", "socat",                      # network tools
}

def get_comm(pid: int) -> str:
    """Read process name from /proc/[pid]/comm"""
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except (FileNotFoundError, PermissionError):
        return "unknown"

def get_ppid(pid: int) -> int:
    """Read parent PID from /proc/[pid]/status"""
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("PPid:"):
                    return int(line.split()[1])
    except (FileNotFoundError, PermissionError):
        pass
    return -1

def get_exe(pid: int) -> str:
    """Read full executable path from /proc/[pid]/exe"""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except (FileNotFoundError, PermissionError, OSError):
        return "unknown"

def get_cmdline(pid: int) -> str:
    """Read full command line from /proc/[pid]/cmdline"""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\x00", b" ").decode(errors="replace").strip()
    except (FileNotFoundError, PermissionError):
        return "unknown"

def get_uid(pid: int) -> int:
    """Read real UID from /proc/[pid]/status"""
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[1])   # real UID
    except (FileNotFoundError, PermissionError):
        pass
    return -1

def build_chain(pid: int, depth: int = 3) -> list:
    """
    Walk up the process tree 'depth' levels.
    Returns a list of dicts from current process up to ancestor.

    Example:
        [
          {"pid": 4821, "comm": "python3", "exe": "/usr/bin/python3", "uid": 1000},
          {"pid": 4810, "comm": "bash",    "exe": "/bin/bash",        "uid": 1000},
          {"pid": 3901, "comm": "firefox", "exe": "/usr/bin/firefox",  "uid": 1000},
        ]
    """
    chain = []
    current = pid

    for _ in range(depth):
        if current <= 1:   # reached init/systemd
            break

        entry = {
            "pid":     current,
            "comm":    get_comm(current),
            "exe":     get_exe(current),
            "cmdline": get_cmdline(current),
            "uid":     get_uid(current),
        }
        chain.append(entry)

        ppid = get_ppid(current)
        if ppid == -1 or ppid == current:
            break
        current = ppid

    return chain

def analyze(pid: int) -> dict:
    """
    Full lineage analysis for a PID.
    Returns a result dict with score, chain, and reason.

    Usage:
        result = analyze(4821)
        if result["suspicious"]:
            add_score(pid, result["score"], "lineage", result["reason"])
    """
    chain = build_chain(pid, depth=3)

    if not chain:
        return {"suspicious": False, "score": 0, "chain": [], "reason": "no chain"}

    # Check each ancestor (skip index 0 — that's the process itself)
    ancestors = chain[1:]
    hit_names = []

    for ancestor in ancestors:
        if ancestor["comm"] in SUSPICIOUS_PARENTS:
            hit_names.append(ancestor["comm"])

    score = 0
    for name in hit_names:
        if name in {"curl", "wget", "aria2c", "nc", "ncat", "netcat", "socat"}:
            score += 6
        elif name in {"firefox", "chrome", "chromium", "brave", "opera"}:
            score += 3
        elif name in {"bash", "zsh", "dash", "ksh", "python3", "python", "perl", "ruby", "php"}:
            score += 1  # weak signal only

    suspicious = score >= 8   # tune threshold

    # Build readable chain string: "python3 → bash → firefox"
    chain_str = " → ".join(e["comm"] for e in chain)

    reason = (
        f"{chain_str}  [suspicious: {', '.join(hit_names)}]"
        if suspicious else
        f"{chain_str}  [clean]"
    )

    return {
        "suspicious": suspicious,
        "score":      score,
        "chain":      chain,
        "chain_str":  chain_str,
        "hit_names":  hit_names,
        "reason":     reason,
    }

def format_chain(chain: list) -> str:
    """Pretty-print a chain for the dashboard / logs."""
    lines = []
    for i, entry in enumerate(chain):
        indent = "  " * i
        arrow  = "└─" if i > 0 else "  "
        lines.append(
            f"{indent}{arrow} PID {entry['pid']:<6} "
            f"{entry['comm']:<12} "
            f"uid={entry['uid']:<5} "
            f"{entry['exe']}"
        )
    return "\n".join(lines)


# ── Standalone test ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys

    pid = int(sys.argv[1]) if len(sys.argv) > 1 else os.getpid()

    print(f"\n[*] Lineage analysis for PID {pid}\n")

    result = analyze(pid)

    print(format_chain(result["chain"]))
    print()

    if result["suspicious"]:
        print(f"[!] SUSPICIOUS — matched: {result['hit_names']}")
        print(f"    score +{result['score']} pts")
    else:
        print(f"[+] CLEAN — no suspicious ancestors found")

    print(f"\n    chain: {result['chain_str']}")