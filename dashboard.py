import time
import random
from blessed import Terminal
from core.engine import FreezeFrameEngine


term = Terminal()

# ── Colors ─────────────────────────────────────────────────────────────────────
def G(t): return t.color_rgb(0, 255, 65)      # green
def GD(t): return t.color_rgb(0, 170, 42)     # green dim
def R(t): return t.color_rgb(255, 51, 51)     # red
def Y(t): return t.color_rgb(255, 215, 0)     # yellow
def B(t): return t.color_rgb(0, 212, 255)     # blue
def P(t): return t.color_rgb(191, 95, 255)    # purple
def D(t): return t.color_rgb(20, 60, 20)      # dark

def score_col(t, s):
    if s >= 85:
        return R(t) + t.bold
    if s >= 60:
        return t.color_rgb(255, 102, 0)
    if s >= 40:
        return Y(t)
    return GD(t)

# ── Drawing helpers ────────────────────────────────────────────────────────────
SPARK = " ▁▂▃▄▅▆▇█"

def W(t, x, y, s):
    print(t.move(y, x) + s + t.normal, end="")

def box(t, x, y, w, h, title="", col=None):
    c = col or GD(t)
    dk = D(t)
    tl, tr, bl, br, hz, vt = "╔", "╗", "╚", "╝", "═", "║"

    if w < 2 or h < 2:
        return

    if title:
        title_cut = title[: max(0, w - 4)]
        top_fill = max(0, (w - 2 - len(title_cut)))
        top = tl + c + title_cut + t.normal + dk + hz * top_fill + tr
    else:
        top = tl + hz * (w - 2) + tr

    W(t, x, y, dk + top + t.normal)
    for i in range(1, h - 1):
        W(t, x, y + i, dk + vt + " " * (w - 2) + vt + t.normal)
    W(t, x, y + h - 1, dk + bl + hz * (w - 2) + br + t.normal)

def spark_line(data, width, mn, mx, col):
    vals = list(data)[-max(1, width):]
    s = ""
    for v in vals:
        r = max(0, min(1, (v - mn) / (mx - mn + 1e-9)))
        s += SPARK[int(r * (len(SPARK) - 1))]
    return col + s + term.normal

def h_bar(v, w, mx, col):
    p = max(0, min(1, v / (mx + 1e-9)))
    f = int(p * max(0, w))
    return col + "█" * f + D(term) + "░" * (max(0, w) - f) + term.normal

def scope(data, width, height, mn, mx, col):
    rows = []
    FULL, UPPER, LOWER, EMPTY = "█", "▀", "▄", " "
    pixel_h = max(1, height * 2)
    vals = list(data)[-max(1, width):]

    for row in range(height):
        line = ""
        for v in vals:
            p = max(0, min(1, (v - mn) / (mx - mn + 1e-9)))
            px = int(p * pixel_h)
            row_top = pixel_h - row * 2 - 1
            row_bot = pixel_h - row * 2 - 2
            top_on = px > row_top
            bot_on = px > row_bot

            if top_on and bot_on:
                line += FULL
            elif top_on:
                line += UPPER
            elif bot_on:
                line += LOWER
            else:
                line += D(term) + "·" + term.normal
        rows.append(col + line + term.normal)
    return rows

def v_bars(data, width, height, mx):
    result = [""] * max(0, height)
    vals = list(data)[-max(1, width):]
    for v in vals:
        h = max(0, min(height, int((v / (mx + 1e-9)) * height)))
        col = R(term) if v > 5 else term.color_rgb(255, 102, 0) if v > 2 else GD(term)
        for row in range(height):
            result[row] += col + "█" + term.normal if row >= (height - h) else " "
    return result

# ── Main draw ──────────────────────────────────────────────────────────────────
def draw(t: Terminal, engine: FreezeFrameEngine):
    snap = engine.snapshot()

    TW = t.width or 100
    TH = t.height or 40

    # Minimum size guard
    if TW < 80 or TH < 28:
        print(t.clear)
        W(t, 2, 2, R(t) + t.bold + "Terminal too small" + t.normal)
        W(t, 2, 4, GD(t) + "Please resize to at least 80x28" + t.normal)
        return

    scores = snap["scores"]
    statuses = snap["statuses"]
    procs = snap["procs"]
    signals = snap["signals"]
    sim_attack = snap["sim_attack"]
    session = snap["session"]
    event_log = snap["events_recent"]

    ent_last = snap["history"]["entropy_last"]
    chi_last = snap["history"]["chi2_last"]
    vel_last = snap["history"]["velocity_last"]

    # for plotting full windows, ask engine internals via safe access pattern
    # (still okay for local dashboard use)
    ent_hist = list(engine.ent_hist)
    chi2_hist = list(engine.chi2_hist)
    vel_hist = list(engine.vel_hist)

    # Header
    uptime = snap["uptime_seconds"]
    h, m, s = uptime // 3600, (uptime % 3600) // 60, uptime % 60

    W(t, 0, 0, D(t) + "═" * TW + t.normal)
    header_left = (
        B(t) + t.bold + "FREEZEFRAME" + t.normal +
        GD(t) + " v1.0 // KERNEL INTERCEPT MODE" + t.normal
    )
    W(t, 1, 0, header_left)
    W(t, max(1, TW - 20), 0, B(t) + time.strftime("%H:%M:%S") + t.normal)
    W(t, max(1, TW - 10), 0, GD(t) + f"{h:02}:{m:02}:{s:02}" + t.normal)
    W(t, 0, 1, D(t) + "─" * TW + t.normal)

    # Top stat row
    labels = ["FILES/WATCHED", "EVENTS/SESSION", "FROZEN/PIDS", "RESTORED"]
    vals = ["47", str(session["events"]), str(session["frozen"]), str(session["restored"])]
    cols = [B(t), Y(t), R(t), G(t)]
    cw = max(20, TW // 4)
    for i, (lb, vl, cl) in enumerate(zip(labels, vals, cols)):
        bx = i * cw
        by = 2
        bw = cw if i < 3 else TW - (3 * cw)  # fill remaining width on last
        box(t, bx, by, bw, 4)
        W(t, bx + 2, by + 1, GD(t) + lb[: max(0, bw - 4)] + t.normal)
        W(t, bx + max(1, bw // 2 - len(vl) // 2), by + 2, cl + t.bold + vl + t.normal)

    # Process table
    py = 6
    pw = TW // 2
    ph = 7
    box(t, 0, py, pw, ph, title="PROCESS_THREAT_MATRIX", col=B(t))
    W(t, 2, py + 1, GD(t) + f"{'PID':<7}{'PROC':<10}{'SCORE':<7}{'BAR':<22}STATUS" + t.normal)

    pids = sorted(procs.keys())
    for ri, pid in enumerate(pids[:3]):
        sc = scores[pid]
        c = score_col(t, sc)
        bar = h_bar(sc, 22, 120, c)
        st = R(t) + "FROZEN" if statuses[pid] == "frozen" else (R(t) + "KILLED" if statuses[pid] == "killed" else GD(t) + "safe")
        W(
            t, 2, py + 2 + ri,
            GD(t) + f"{pid:<7}" +
            B(t) + f"{procs[pid]:<10}" +
            c + f"{sc:<7}" + t.normal +
            bar + "  " + st + t.normal
        )

    # Signal weights (focus PID 4821 if present)
    sx = pw
    sw = TW - pw
    box(t, sx, py, sw, ph, title="SIGNAL_WEIGHTS", col=P(t))

    focus_pid = 4821 if 4821 in signals else pids[0]
    sig = signals[focus_pid]
    sig_list = [
        ("HONEYFILE", sig["honey"], 40, R(t)),
        ("ENTROPY", sig["entropy"], 25, Y(t)),
        ("CHI2", sig["chi2"], 15, Y(t)),
        ("VELOCITY", sig["velocity"], 20, term.color_rgb(255, 102, 0)),
        ("LINEAGE", sig["lineage"], 15, P(t)),
    ]
    for ri, (lb, pts, mx, cl) in enumerate(sig_list):
        bar = h_bar(pts, max(5, sw - 20), mx, cl)
        W(t, sx + 2, py + 1 + ri, GD(t) + f"{lb:<10}" + bar + cl + f" {pts:>2}/{mx}" + t.normal)

    # Oscilloscopes
    oy = py + ph
    ow = TW // 3
    oh = 8
    e_col = R(t) if ent_last > 7.5 else Y(t) if ent_last > 5 else G(t)
    c_col = R(t) if chi_last < 300 else Y(t) if chi_last < 500 else G(t)

    box(t, 0, oy, ow, oh, title=f"ENTROPY  now:{ent_last:.2f}", col=e_col)
    box(t, ow, oy, ow, oh, title=f"CHI2     now:{chi_last:.0f}", col=c_col)
    box(t, ow * 2, oy, TW - ow * 2, oh, title=f"VELOCITY now:{vel_last:.1f}/s", col=Y(t) if vel_last > 5 else GD(t))

    e_rows = scope(ent_hist, ow - 2, oh - 2, 0, 8, e_col)
    c_rows = scope(chi2_hist, ow - 2, oh - 2, 0, 1000, c_col)
    v_rows = v_bars(vel_hist, TW - ow * 2 - 2, oh - 2, 15)

    for ri in range(oh - 2):
        W(t, 1, oy + 1 + ri, e_rows[ri] if ri < len(e_rows) else "")
        W(t, ow + 1, oy + 1 + ri, c_rows[ri] if ri < len(c_rows) else "")
        W(t, ow * 2 + 1, oy + 1 + ri, v_rows[ri] if ri < len(v_rows) else "")

    # Sparkline row
    sy = oy + oh
    sl_w = max(10, (TW - 20) // 2)
    spark = (
        GD(t) + " Entropy  " + t.normal +
        spark_line(ent_hist, sl_w, 0, 8, e_col) +
        GD(t) + "  Chi²  " + t.normal +
        spark_line(chi2_hist, sl_w, 0, 1000, c_col)
    )
    W(t, 0, sy, spark[:TW])
    W(t, max(1, TW - 18), sy, GD(t) + f"thr:7.5/{int(chi_last)}" + t.normal)

    # Event log
    ly = sy + 1
    lh = 7
    lw = TW * 2 // 3
    box(t, 0, ly, lw, lh, title="FORENSIC_EVENT_JOURNAL", col=GD(t))
    for ri, ev in enumerate(list(event_log)[: lh - 2]):
        etype = ev["type"]
        msg = ev["msg"][: max(10, lw - 24)]
        ec = (
            R(t) if ("HONEYFILE" in etype or "FREEZE" in etype or "KILL" in etype)
            else Y(t) if ("ENTROPY" in etype or "CHI" in etype or "VELOCITY" in etype)
            else G(t) if ("RESTORE" in etype)
            else GD(t)
        )
        W(
            t, 2, ly + 1 + ri,
            GD(t) + ev["ts"] + " " +
            ec + f"[{etype:<9}]" + t.normal +
            t.color_rgb(80, 80, 80) + msg + t.normal
        )

    # Hex panel
    hx = lw
    hw = TW - lw
    hy = ly
    box(t, hx, hy, hw, lh, title="HEAP_PROBE", col=Y(t) if sim_attack else GD(t))
    cells_per_row = max(1, (hw - 2) // 3)
    hex_vals = [random.randint(0, 255) for _ in range(cells_per_row * (lh - 2))]
    for ri in range(lh - 2):
        row = ""
        for ci in range(cells_per_row):
            idx = ri * cells_per_row + ci
            v = hex_vals[idx] if idx < len(hex_vals) else 0
            c = R(t) if sim_attack and v > 200 else Y(t) if v > 220 else GD(t)
            row += c + f"{v:02x} " + t.normal
        W(t, hx + 1, hy + 1 + ri, row[: max(0, hw - 2)])

    # Footer
    fy = ly + lh
    W(t, 0, fy, D(t) + "─" * TW + t.normal)
    atk_str = R(t) + t.bold + "[ ATTACKING ]" + t.normal if sim_attack else GD(t) + "[ MONITORING ]" + t.normal
    footer = (
        GD(t) + "r" + t.normal + " attack  " +
        GD(t) + "f" + t.normal + " freeze  " +
        GD(t) + "x" + t.normal + " restore  " +
        GD(t) + "k" + t.normal + " kill  " +
        GD(t) + "q" + t.normal + " quit    " + atk_str
    )
    W(t, 2, fy + 1, footer[: max(0, TW - 4)])


def run_dashboard(engine: FreezeFrameEngine):
    """
    Launch interactive TUI dashboard connected to FreezeFrameEngine.
    Controls:
      r = toggle attack simulation
      f = freeze PID 4821
      x = restore PID 4821 + clear score/signals
      k = kill PID 4821
      q = quit
    """
    engine.start()

    with term.fullscreen(), term.hidden_cursor(), term.cbreak():
        print(term.clear)
        running = True
        while running:
            try:
                draw(term, engine)
            except Exception:
                # Keep TUI resilient; never crash on rendering glitches
                pass

            key = term.inkey(timeout=0.18)
            if not key:
                continue

            k = key.lower()
            if k == "q":
                running = False
            elif k == "r":
                engine.set_simulation(not engine.snapshot()["sim_attack"])
            elif k == "f":
                engine.freeze(4821, reason="manual")
            elif k == "x":
                engine.restore(4821, reason="manual")
                engine.set_simulation(False)
                engine.add_event("RESTORE", "vault/ restored — 4 files decrypted // no ransom paid")
            elif k == "k":
                engine.kill(4821, reason="manual")

    engine.stop()
    print(term.clear + term.move(0, 0) + "FreezeFrame dashboard stopped.\n")