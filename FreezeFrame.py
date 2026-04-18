import argparse
import json
from core.engine import FreezeFrameEngine
from dashboard import run_dashboard

def build_parser():
    p = argparse.ArgumentParser(
        prog="freezeframe",
        description="FreezeFrame ransomware interception toolkit"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("dashboard", help="Launch terminal dashboard")

    headless = sub.add_parser("headless", help="Run detection loop without UI")
    headless.add_argument("--interval", type=float, default=0.25)

    fr = sub.add_parser("freeze", help="Freeze a process")
    fr.add_argument("--pid", type=int, required=True)

    rs = sub.add_parser("restore", help="Restore a frozen process")
    rs.add_argument("--pid", type=int, required=True)

    kl = sub.add_parser("kill", help="Kill a process")
    kl.add_argument("--pid", type=int, required=True)

    st = sub.add_parser("status", help="Show current status")
    st.add_argument("--json", action="store_true")

    sim = sub.add_parser("simulate", help="Toggle attack simulation")
    g = sim.add_mutually_exclusive_group(required=True)
    g.add_argument("--on", action="store_true")
    g.add_argument("--off", action="store_true")

    return p

def main():
    parser = build_parser()
    args = parser.parse_args()
    engine = FreezeFrameEngine()

    if args.cmd == "dashboard":
        run_dashboard(engine)
    elif args.cmd == "headless":
        engine.run_headless(interval=args.interval)
    elif args.cmd == "freeze":
        engine.freeze(args.pid, reason="manual")
    elif args.cmd == "restore":
        engine.restore(args.pid, reason="manual")
    elif args.cmd == "kill":
        engine.kill(args.pid, reason="manual")
    elif args.cmd == "simulate":
        engine.set_simulation(args.on)
    elif args.cmd == "status":
        snap = engine.snapshot()
        print(json.dumps(snap, indent=2) if args.json else engine.format_status())

if __name__ == "__main__":
    main()