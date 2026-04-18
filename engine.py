import time
import math
import random
import threading
import collections
from typing import Dict, Any, Optional, Callable, List


class FreezeFrameEngine:
    """
    Integration-friendly core engine for FreezeFrame.

    - Keeps all mutable runtime state in one place
    - Exposes simple methods for CLI and other modules
    - Runs simulation in a background thread
    - Avoids UI dependencies (no blessed import here)
    """

    def __init__(self, tick_seconds: float = 0.25):
        self.tick_seconds = tick_seconds

        # Runtime flags
        self.running = False
        self.sim_attack = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._start_time = time.time()

        # Core state
        self.scores: Dict[int, int] = {4821: 0, 5102: 0, 3901: 0}
        self.statuses: Dict[int, str] = {4821: "safe", 5102: "safe", 3901: "safe"}
        self.procs: Dict[int, str] = {4821: "python3", 5102: "curl", 3901: "nano"}

        self.signals: Dict[int, Dict[str, int]] = {
            4821: {"honey": 0, "entropy": 0, "chi2": 0, "velocity": 0, "lineage": 0},
            5102: {"honey": 0, "entropy": 0, "chi2": 0, "velocity": 0, "lineage": 0},
            3901: {"honey": 0, "entropy": 0, "chi2": 0, "velocity": 0, "lineage": 0},
        }

        self.ent_hist = collections.deque([3.5] * 80, maxlen=80)
        self.chi2_hist = collections.deque([720.0] * 80, maxlen=80)
        self.vel_hist = collections.deque([0.0] * 40, maxlen=40)

        self.event_log = collections.deque(maxlen=100)  # larger for integrations
        self.session = {"events": 0, "frozen": 0, "restored": 0}

        # Optional hooks for integrations (journal/logger/etc.)
        self._event_callbacks: List[Callable[[Dict[str, Any]], None]] = []

        # Startup events
        self.add_event("INFO", "kernel hooks mounted // FAN_CLASS_PRE_CONTENT active")
        self.add_event("INFO", "baseline scan complete // 47 files indexed")
        self.add_event("INFO", "honeyfiles deployed // .ff_honey/ → 3 decoys ready")

    # -------------------------------------------------------------------------
    # Lifecycle
    # -------------------------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self.running:
                return
            self.running = True
            self._thread = threading.Thread(target=self._simulate_loop, daemon=True)
            self._thread.start()
            self.add_event("INFO", "engine started")

    def stop(self, timeout: float = 2.0) -> None:
        with self._lock:
            self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.add_event("INFO", "engine stopped")

    def run_headless(self, interval: Optional[float] = None) -> None:
        """
        Convenience mode for CLI: starts engine and keeps process alive until Ctrl+C.
        """
        if interval is not None:
            self.tick_seconds = max(0.05, float(interval))
        self.start()
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop()

    # -------------------------------------------------------------------------
    # Integration hooks
    # -------------------------------------------------------------------------
    def on_event(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Register callback(event_dict) for each new event.
        """
        self._event_callbacks.append(callback)

    def add_event(self, etype: str, msg: str) -> None:
        event = {"ts": time.strftime("%H:%M:%S"), "type": etype, "msg": msg}
        with self._lock:
            self.event_log.appendleft(event)
            self.session["events"] += 1

        # Callbacks are best-effort, isolated from core loop failures
        for cb in list(self._event_callbacks):
            try:
                cb(event)
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # Process actions
    # -------------------------------------------------------------------------
    def freeze(self, pid: int, reason: str = "manual") -> bool:
        with self._lock:
            if pid not in self.statuses:
                self.add_event("WARN", f"freeze failed: unknown PID {pid}")
                return False
            if self.statuses[pid] == "killed":
                self.add_event("WARN", f"freeze skipped: PID {pid} already killed")
                return False

            if self.statuses[pid] != "frozen":
                self.statuses[pid] = "frozen"
                self.session["frozen"] += 1
                self.add_event("FREEZE", f"SIGSTOP → PID {pid} ({reason})")
            return True

    def restore(self, pid: int, reason: str = "manual") -> bool:
        with self._lock:
            if pid not in self.statuses:
                self.add_event("WARN", f"restore failed: unknown PID {pid}")
                return False
            if self.statuses[pid] == "killed":
                self.add_event("WARN", f"restore failed: PID {pid} is killed")
                return False

            self.statuses[pid] = "safe"
            self.scores[pid] = 0
            for k in self.signals[pid]:
                self.signals[pid][k] = 0
            self.session["restored"] += 1
            self.add_event("RESTORE", f"SIGCONT → PID {pid} ({reason})")
            return True

    def kill(self, pid: int, reason: str = "manual") -> bool:
        with self._lock:
            if pid not in self.statuses:
                self.add_event("WARN", f"kill failed: unknown PID {pid}")
                return False

            self.statuses[pid] = "killed"
            if pid == 4821:
                self.sim_attack = False
            self.add_event("KILL", f"SIGKILL → PID {pid} ({reason})")
            return True

    def set_simulation(self, enabled: bool) -> None:
        with self._lock:
            self.sim_attack = bool(enabled)
            self.add_event("INFO", f"simulation {'STARTED' if enabled else 'STOPPED'}")

    # -------------------------------------------------------------------------
    # Scoring helpers (for detector/scorer integrations)
    # -------------------------------------------------------------------------
    def register_signal(self, pid: int, signal_name: str, points: int, cap: Optional[int] = None) -> bool:
        """
        Generic API for external detectors:
          register_signal(4821, "entropy", 3, cap=25)
        """
        with self._lock:
            if pid not in self.signals:
                self.add_event("WARN", f"signal rejected: unknown PID {pid}")
                return False
            if signal_name not in self.signals[pid]:
                self.add_event("WARN", f"signal rejected: unknown signal '{signal_name}'")
                return False

            new_val = self.signals[pid][signal_name] + int(points)
            if cap is not None:
                new_val = min(cap, new_val)
            self.signals[pid][signal_name] = max(0, new_val)

            self.scores[pid] = max(0, min(120, self.scores[pid] + int(points)))

            if self.scores[pid] >= 60 and self.statuses[pid] == "safe":
                self.statuses[pid] = "frozen"
                self.session["frozen"] += 1
                self.add_event("FREEZE", f"SIGSTOP → PID {pid} score={self.scores[pid]} ≥ 60")
            return True

    # -------------------------------------------------------------------------
    # Read APIs
    # -------------------------------------------------------------------------
    def uptime_seconds(self) -> int:
        return int(time.time() - self._start_time)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "sim_attack": self.sim_attack,
                "uptime_seconds": self.uptime_seconds(),
                "scores": dict(self.scores),
                "statuses": dict(self.statuses),
                "procs": dict(self.procs),
                "signals": {pid: dict(v) for pid, v in self.signals.items()},
                "history": {
                    "entropy_last": float(self.ent_hist[-1]),
                    "chi2_last": float(self.chi2_hist[-1]),
                    "velocity_last": float(self.vel_hist[-1]),
                    "entropy_len": len(self.ent_hist),
                    "chi2_len": len(self.chi2_hist),
                    "velocity_len": len(self.vel_hist),
                },
                "session": dict(self.session),
                "events_recent": list(self.event_log)[:10],
            }

    def format_status(self) -> str:
        snap = self.snapshot()
        lines = []
        lines.append(
            f"FreezeFrame Engine | running={snap['running']} "
            f"sim_attack={snap['sim_attack']} uptime={snap['uptime_seconds']}s"
        )
        lines.append(
            f"Session: events={snap['session']['events']} frozen={snap['session']['frozen']} restored={snap['session']['restored']}"
        )
        lines.append("Processes:")
        for pid in sorted(self.procs.keys()):
            proc = self.procs[pid]
            st = self.statuses[pid]
            sc = self.scores[pid]
            lines.append(f"  - PID {pid:<5} {proc:<10} status={st:<7} score={sc}")
        lines.append(
            "Metrics: "
            f"entropy={snap['history']['entropy_last']:.2f} "
            f"chi2={snap['history']['chi2_last']:.0f} "
            f"velocity={snap['history']['velocity_last']:.2f}/s"
        )
        return "\n".join(lines)

    # -------------------------------------------------------------------------
    # Internal simulation loop
    # -------------------------------------------------------------------------
    def _simulate_loop(self) -> None:
        while True:
            with self._lock:
                if not self.running:
                    break
                attack = self.sim_attack

            if attack:
                self._tick_attack()
            else:
                self._tick_baseline()

            time.sleep(self.tick_seconds)

    def _tick_attack(self) -> None:
        p = 4821

        with self._lock:
            if self.statuses.get(p) == "killed":
                self.sim_attack = False
                return

            e = min(8.0, self.ent_hist[-1] + random.uniform(0.1, 0.35))
            c = max(0.0, self.chi2_hist[-1] - random.uniform(25, 60))
            v = min(15.0, self.vel_hist[-1] + random.uniform(0.3, 1.8))

            self.ent_hist.append(e)
            self.chi2_hist.append(c)
            self.vel_hist.append(v)

            if e > 7.5:
                self.signals[p]["entropy"] = min(25, self.signals[p]["entropy"] + 3)
                self.scores[p] = min(120, self.scores[p] + 3)

            if c < 400:
                self.signals[p]["chi2"] = min(15, self.signals[p]["chi2"] + 2)
                self.scores[p] = min(120, self.scores[p] + 2)

            if v > 5.0:
                self.signals[p]["velocity"] = min(20, self.signals[p]["velocity"] + 2)
                self.scores[p] = min(120, self.scores[p] + 2)

            if random.random() < 0.025:
                self.signals[p]["honey"] = min(40, self.signals[p]["honey"] + 40)
                self.scores[p] = min(120, self.scores[p] + 40)
                self.add_event("HONEYFILE", f".ff_honey/notes.txt WRITE PID {p} +40pts")

            if random.random() < 0.015 and self.signals[p]["lineage"] == 0:
                self.signals[p]["lineage"] = 15
                self.scores[p] = min(120, self.scores[p] + 15)
                self.add_event("LINEAGE", f"{p}→bash→firefox suspicious chain +15pts")

            if self.scores[p] >= 60 and self.statuses[p] == "safe":
                self.statuses[p] = "frozen"
                self.session["frozen"] += 1
                self.add_event("FREEZE", f"SIGSTOP → PID {p} score={self.scores[p]} ≥ 60")

    def _tick_baseline(self) -> None:
        with self._lock:
            base = 3.5 + math.sin(time.time() * 0.2) * 0.4
            self.ent_hist.append(base + random.gauss(0, 0.08))
            self.chi2_hist.append(max(400, 700 + random.gauss(0, 35)))
            self.vel_hist.append(max(0, random.gauss(0.2, 0.15)))

            for p in list(self.scores.keys()):
                if self.statuses[p] not in ("frozen", "killed"):
                    self.scores[p] = max(0, self.scores[p] - 1)
                    for k in self.signals[p]:
                        self.signals[p][k] = max(0, self.signals[p][k] - 1)