import json, math, os, queue, subprocess, threading, time, tkinter as tk

HOME = os.path.expanduser("~")

# ---------- battery sources ----------
PS = r"""
$key = '{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2'
$r = foreach ($d in Get-PnpDevice -PresentOnly) {
  $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName $key -ErrorAction SilentlyContinue
  if ($p -and $p.Data -ne $null) { [pscustomobject]@{ name = $d.FriendlyName; level = [int]$p.Data } }
}
@($r) | ConvertTo-Json -Compress
"""

def read_windows_battery():
    """Works for Bluetooth / devices Windows can read."""
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", PS],
                             capture_output=True, text=True, timeout=12,
                             creationflags=0x08000000).stdout.strip()
        data = json.loads(out) if out else []
        data = [data] if isinstance(data, dict) else data
        for d in data:
            if any(k in d["name"].lower() for k in ("attack", "shark", "mouse")):
                return d["level"], d["name"]
        return (data[0]["level"], data[0]["name"]) if data else None
    except Exception:
        return None

def load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return {**default, **data} if isinstance(default, dict) else data
    except Exception:
        return default

def save(path, obj):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f)
    except OSError:
        pass

CACHE = os.path.join(HOME, ".attack_shark_battery.json")
LOG = os.path.join(HOME, "attack_shark_log.txt")
LAST = {"level": None, "status": 1, "t": 0, "raw": ""}
try:
    with open(CACHE, encoding="utf-8") as _f:
        LAST.update(json.load(_f))
except Exception:
    pass

# Dongles: (VID, PID) -> name. 1D57:FA60 is tested. Other Attack Shark models are
# picked up by vendor ID / name and read the same way; anything unknown they send
# is saved to attack_shark_unknown.txt so their format can be added later.
KNOWN = {(0x1D57, 0xFA60): "Attack Shark 2.4G"}
VIDS = {0x1D57, 0x3554}           # 3554 = Compx receivers used by several models
UNKNOWN_LOG = os.path.join(HOME, "attack_shark_unknown.txt")
_saved = [0]

def dev_name(d):
    k = (d["vendor_id"], d["product_id"])
    return KNOWN.get(k) or f"Attack Shark ({k[0]:04X}:{k[1]:04X})"

def candidates():
    import hid
    out = []
    for d in hid.enumerate():
        name = f"{d.get('manufacturer_string') or ''} {d.get('product_string') or ''}".lower()
        if (d["vendor_id"] in VIDS or "attack" in name or "shark" in name) and \
                (d["usage_page"] == 0x000A or d["usage_page"] >= 0xFF00):
            out.append(d)
    return out

def parse(data):
    """-> (charging 0/1, percent) or None"""
    if len(data) >= 5 and data[0] == 3 and data[1] == 0x55 and data[2] == 0x40 and 0 <= data[4] <= 100:
        return int(data[3] != 1), data[4]
    return None

def on_reading(data, name):
    st = data[3]
    hx = bytes(data[:5]).hex(" ")
    changed = hx != LAST.get("log")
    if changed:
        LAST["log"] = hx
        try:
            with open(LOG, "a", encoding="utf-8") as lf:
                lf.write(time.strftime("%Y-%m-%d %H:%M:%S ") + hx + "\n")
        except OSError:
            pass
    LAST.update(level=data[4], status=st, t=time.time(), raw=hx, dev=name)
    if changed or time.time() - _saved[0] > 60:
        _saved[0] = time.time()
        save(CACHE, LAST)

def log_unknown(d, data, seen):
    key = (d["path"], bytes(data[:3]))
    if key in seen or len(seen) > 200:
        return
    seen.add(key)
    try:
        if os.path.exists(UNKNOWN_LOG) and os.path.getsize(UNKNOWN_LOG) > 200_000:
            return
        with open(UNKNOWN_LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {d['vendor_id']:04X}:{d['product_id']:04X} "
                    f"page {d['usage_page']:04X} iface {d['interface_number']}  {bytes(data[:16]).hex(' ')}\n")
    except OSError:
        pass

def listen_path(d, active, seen):
    import hid
    h = None
    try:
        h = hid.device()
        h.open_path(d["path"])
        name = dev_name(d)
        while True:
            data = h.read(64, 1000)
            if not data:
                continue
            if parse(data):
                on_reading(data, name)
            else:
                log_unknown(d, data, seen)
    except Exception:
        time.sleep(3)
    finally:
        try:
            h and h.close()
        except Exception:
            pass
        active.discard(d["path"])

def dongle_listener():
    """One reader per matching receiver interface; rescans every 5 s for
    receivers plugged in later."""
    try:
        import hid  # noqa: F401
    except ImportError:
        return
    active, seen = set(), set()
    while True:
        try:
            for d in candidates():
                if d["path"] not in active:
                    active.add(d["path"])
                    threading.Thread(target=listen_path, args=(d, active, seen), daemon=True).start()
        except Exception:
            pass
        time.sleep(5)

def device_report():
    """Text report the user can send so a new Attack Shark model can be supported."""
    lines = [f"Attack Shark Battery v{VERSION}", time.strftime("%Y-%m-%d %H:%M"), "", "HID devices:"]
    try:
        import hid
        for d in hid.enumerate():
            lines.append(f"  {d['vendor_id']:04X}:{d['product_id']:04X} page {d['usage_page']:04X} "
                         f"usage {d['usage']:04X} iface {d['interface_number']}  "
                         f"{d['manufacturer_string']} / {d['product_string']}")
    except Exception as e:
        lines.append(f"  (hidapi error: {e})")
    lines += ["", "Unknown packets:"]
    try:
        with open(UNKNOWN_LOG, encoding="utf-8") as f:
            lines += f.read().splitlines()[-150:]
    except OSError:
        lines.append("  (none)")
    text = "\n".join(lines)
    for folder in (os.path.join(HOME, "Desktop"), HOME):
        path = os.path.join(folder, "attack_shark_report.txt")
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            return path
        except OSError:
            continue

# ---------- UI ----------
import sys, glob, re, webbrowser
from functools import lru_cache
from PIL import Image, ImageDraw, ImageFont, ImageFilter, ImageChops, ImageColor, ImageTk
try:
    import pystray
except ImportError:
    pystray = None
try:
    import arabic_reshaper
    from bidi.algorithm import get_display
except ImportError:
    arabic_reshaper = None

VERSION = "0.6"
WHATS_NEW = [                     # shown once after the app updates itself
    "طلب التحديث يبقى حتى لو قفلت التطبيق وفتحته",
    "ما ينقفل التطبيق وهو يحدّث، وما ينفتح مرتين",
    "يشوف التحديث أول ما ينرفع، بدون انتظار",
]
INSTAGRAM_USER = "ixx34x"   # <- put your Instagram username here
GITHUB_REPO = "imX34/attack-shark-battery"   # <- your GitHub repo (user/name)
S, WW, HH = 2, 400, 574                  # S = supersampling for smooth edges
CX, CY, R, T = 200, 228, 124, 12          # ring centre, outer radius, thickness (1x)

THEMES = {
    "light": dict(top="#F7F9FC", bottom="#EBF0F5", card="#FFFFFF", line="#E2E8EF", ink="#17212B",
                  sub="#6A7A8B", track="#DFE6EE", pill="#EEF2F6", shadow=(30, 50, 80),
                  good="#12A594", amber="#D9950F", red="#E5484D", accent="#2F6BFF", glow=0.55),
    "dark": dict(top="#161C24", bottom="#0E1218", card="#1A212B", line="#252F3B", ink="#E6EDF3",
                 sub="#8A99A8", track="#252F3B", pill="#1F2732", shadow=(0, 0, 0),
                 good="#2CB9A6", amber="#E0A63A", red="#E5636A", accent="#3B76F6", glow=0.35),
}

CFG_FILE = os.path.join(HOME, ".attack_shark_settings.json")
EV_FILE = os.path.join(HOME, ".attack_shark_events.json")

CFG = load(CFG_FILE, {"low": 10, "full": 100, "pct": True, "theme": "auto", "remind": 2,
                      "reminded": 0, "upd_notified": ""})

def system_dark():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
    except Exception:
        return False

def theme_name():
    t = CFG.get("theme", "auto")
    return t if t in THEMES else ("dark" if system_dark() else "light")

# ---------- reading history & estimates ----------
# EV holds only changes: [time, level, charging(0/1)]
def seed_events():
    ev = []
    try:
        with open(LOG, encoding="utf-8") as f:
            for line in f:
                p = line.split()
                if len(p) >= 7 and p[2:5] == ["03", "55", "40"]:
                    lvl = int(p[6], 16)
                    if lvl <= 100:
                        t = time.mktime(time.strptime(p[0] + " " + p[1], "%Y-%m-%d %H:%M:%S"))
                        ev.append([t, lvl, int(p[5] != "01")])
    except (OSError, ValueError):
        pass
    out = []
    for e in ev:
        if not out or e[1:] != out[-1][1:]:
            out.append(e)
    return out

EV = load(EV_FILE, None)
if not isinstance(EV, list):
    EV = seed_events()
    save(EV_FILE, EV)

def record(t, level, chg):
    if not EV or EV[-1][1:] != [level, chg]:
        EV.append([t, level, chg])
        del EV[:-3000]
        save(EV_FILE, EV)
        return True
    return False

def charge_sessions(ev):
    """(start, level_before, end or None, level_reported_at_end or None)"""
    out, i, n = [], 0, len(ev)
    while i < n:
        if not ev[i][2]:
            i += 1
            continue
        j = i
        while j < n and ev[j][2]:
            j += 1
        before = None
        if i and ev[i][0] - ev[i - 1][0] < 86400:
            before = ev[i - 1][1]
        if before is None:   # first charging packet still carries the real level, unless it says 100
            lv = [e[1] for e in ev[i:j] if e[1] < 100]
            before = lv[0] if lv else None
        end = ev[j] if j < n else None
        out.append((ev[i][0], before, end and end[0], end and end[1]))
        i = j
    return out

def charge_rate(ev):
    """% per hour while charging, learned from past charges (default 40)."""
    rs = []
    for s, b, e, a in charge_sessions(ev):
        if b is None or e is None or a is None or a >= 100:
            continue
        h = (e - s) / 3600
        if h >= 0.15 and a - b >= 5:
            rs.append((a - b) / h)
    rs = rs[-5:]
    return min(max(sum(rs) / len(rs), 15), 120) if rs else 40.0

def discharge_rate(ev, now):
    """% per hour on battery over the last 30 days (wall clock, sleep included)."""
    drop = hours = 0.0
    ev = real_ev(ev)
    i, n = 0, len(ev)
    while i < n:
        if ev[i][2]:
            i += 1
            continue
        j = i
        while j < n and not ev[j][2]:
            j += 1
        run = ev[i:j]
        if i > 0:   # right after charging the reading is inflated, let it settle
            run = [e for e in run if e[0] - ev[i][0] >= 2 * 3600]
        run = [e for e in run if now - e[0] <= 30 * 86400]
        if len(run) >= 2 and run[0][1] > run[-1][1]:
            drop += run[0][1] - run[-1][1]
            hours += (run[-1][0] - run[0][0]) / 3600
        i = j
    return drop / hours if hours >= 12 and drop >= 3 else None

def real_ev(ev):
    """Drops finished charging blips shorter than 5 minutes (cable touched / plugged
    for a moment) so they do not count as a charge."""
    out, i, n = [], 0, len(ev)
    while i < n:
        if not ev[i][2]:
            out.append(ev[i])
            i += 1
            continue
        j = i
        while j < n and ev[j][2]:
            j += 1
        if j == n or ev[j][0] - ev[i][0] >= 300:
            out.extend(ev[i:j])
        i = j
    return out

def settled_level(ev):
    """Level on battery can only go down: ignore jitter upwards and the
    inflated value reported right after unplugging."""
    ev = real_ev(ev)
    k = len(ev)
    while k and not ev[k - 1][2]:
        k -= 1
    disp = None
    for e in ev[k:]:
        if disp is None or e[1] < disp or e[1] >= disp + 5:
            disp = e[1]
    return disp, (ev[k][0] if k and k < len(ev) else None)

def fmt(h):
    if h >= 48:
        d = h / 24
        return f"{d:.0f} يوم" if d >= 10 else f"{d:.1f} يوم"
    m = int(round(h * 60))
    return f"{m // 60} س {m % 60} د" if m >= 60 else f"{max(m, 1)} د"

def ago(sec):
    m = int(sec // 60)
    if m < 1:
        return "الآن"
    if m < 60:
        return f"قبل {m} د"
    if m < 48 * 60:
        return f"قبل {m // 60} س"
    return f"قبل {m // 1440} يوم"

def per_day(rate_h):
    d = rate_h * 24
    return f"{d:.1f}% يومياً" if d < 10 else f"{d:.0f}% يومياً"

def model(now, fallback):
    """Everything the window shows, derived from the reading history."""
    if not EV or LAST["level"] is None:
        if fallback:
            return dict(level=fallback[0], chg=False, status="مستوى البطارية", sub="قراءة من ويندوز",
                        cards=(("يكفي تقريباً", "—"), ("الاستهلاك", "—")), conn="ok")
        return dict(level=None, chg=False, status="حرّك الماوس لقراءة البطارية",
                    sub="بانتظار إشارة من الدونجل", cards=(("يكفي تقريباً", "—"), ("الاستهلاك", "—")), conn="none")
    age = now - LAST["t"]
    conn = "ok" if age < 180 else "idle"
    if EV[-1][2]:
        s, before = charge_sessions(EV)[-1][:2]
        rate = charge_rate(EV)
        live = age < 600
        tref = now if live else LAST["t"]
        lvl = int(min(99, (before if before is not None else 50) + rate * (tref - s) / 3600))
        left = (100 - lvl) / rate
        return dict(level=lvl, chg=live, status="جارٍ الشحن" if live else "كان يشحن",
                    sub="النسبة أثناء الشحن تقديرية" if live else "آخر قراءة " + ago(age),
                    cards=(("يمتلئ بعد", "قريباً" if lvl >= 97 else "~ " + fmt(left)),
                           ("سرعة الشحن", f"~ {rate:.0f}% / ساعة")), conn=conn)
    lvl, unplugged = settled_level(EV)
    rate = discharge_rate(EV, now)
    if unplugged and now - unplugged < 2 * 3600:
        sub = "القراءة تستقر بعد الشحن"
    else:
        sub = "آخر قراءة " + ago(age)
    status = ("مشحون بالكامل" if lvl >= 100 else
              "الشحن منخفض، اشحن الماوس" if lvl <= 15 else "مستوى البطارية")
    if rate:
        cards = (("يكفي تقريباً", fmt(lvl / rate)), ("الاستهلاك", per_day(rate)))
    else:
        cards = (("يكفي تقريباً", "يحتاج يوم استخدام"), ("الاستهلاك", "يتعلّم…"))
    return dict(level=lvl, chg=False, status=status, sub=sub, cards=cards, conn=conn,
                left_h=lvl / rate if rate else None, cycle=unplugged or -1)


MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس",
          "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"]

def day_str(t):
    lt = time.localtime(t)
    return f"{lt.tm_mday} {MONTHS[lt.tm_mon - 1]}"

def charges(ev, now):
    """Real charges only: merges plug/unplug blips < 15 min apart, drops ones under 5 min."""
    out = []
    for st, b, e, a in charge_sessions(ev):
        if out and out[-1][2] is not None and st - out[-1][2] < 900:
            out[-1] = (out[-1][0], out[-1][1], e, a)
        else:
            out.append((st, b, e, a))
    return [c for c in out if ((c[2] or now) - c[0]) >= 300]

def summary(now):
    ch = charges(EV, now)
    lt = time.localtime(now)
    month = [c for c in ch if time.localtime(c[0])[:2] == lt[:2]]
    gaps = [(b[0] - a[0]) / 86400 for a, b in zip(ch, ch[1:])][-6:]
    rate = discharge_rate(EV, now)
    rows = []
    for st, b, e, a in reversed(ch[-5:]):
        dur = fmt(((e or now) - st) / 3600)
        to = "يشحن الآن" if e is None else ("100%" if a is None or a >= 100 else f"{a}%")
        rows.append((day_str(st), f"{b}%" if b is not None else "?", to, dur))
    return dict(
        cards=(("شحنات هالشهر", str(len(month))),
               ("بين كل شحنة والثانية", fmt(sum(gaps) / len(gaps) * 24) if gaps else "—"),
               ("الاستهلاك اليومي", per_day(rate) if rate else "—"),
               ("الشحنة الكاملة تكفي", fmt(100 / rate) if rate else "—")),
        rows=rows,
        since=f"البيانات من {day_str(EV[0][0])}" if EV else "لا توجد بيانات بعد",
        dev=LAST.get("dev") or "")

def user_busy():
    """True while a full-screen game / presentation is running: hold reminders."""
    try:
        import ctypes
        st = ctypes.c_int()
        ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(st))
        return st.value in (2, 3, 4)
    except Exception:
        return False

# ---------- updates from GitHub ----------
RAW_URL = os.environ.get("ASB_RAW_URL") or f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/attack_shark_battery.py"
EXE_URL = os.environ.get("ASB_EXE_URL") or f"https://github.com/{GITHUB_REPO}/raw/main/AttackSharkBattery.exe"
UA = {"User-Agent": "AttackSharkBattery", "Cache-Control": "no-cache"}

def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))

API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/contents/attack_shark_battery.py"

def latest_version():
    """Asks the GitHub API first: raw.githubusercontent.com caches files for
    5 minutes, so right after an upload it still shows the old VERSION."""
    import urllib.request
    urls = [] if os.environ.get("ASB_RAW_URL") else [(API_URL, {"Accept": "application/vnd.github.raw"})]
    urls.append((f"{RAW_URL}?t={int(time.time())}", {}))
    for url, extra in urls:
        try:
            req = urllib.request.Request(url, headers={**UA, **extra})
            with urllib.request.urlopen(req, timeout=15) as r:
                text = r.read(200_000).decode("utf-8", "replace")
            m = re.search(r'^VERSION\s*=\s*["\']([\d.]+)["\']', text, re.M)
            if m:
                return m.group(1)
        except Exception:
            continue
    return None

def download(url, dest, progress):
    import urllib.request
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30) as r, open(dest, "wb") as f:
        total, got = int(r.headers.get("Content-Length") or 0), 0
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            f.write(chunk)
            got += len(chunk)
            progress(got / total if total else None)
    with open(dest, "rb") as f:
        if f.read(2) != b"MZ" or os.path.getsize(dest) < 1_000_000:
            raise ValueError("downloaded file is not the app")

def install_and_restart(new, show):
    """Windows lets a running exe be renamed, so swap files then start the new one."""
    exe = sys.executable
    old = exe + ".old"
    try:
        os.remove(old)
    except OSError:
        pass
    os.replace(exe, old)
    try:
        os.replace(new, exe)
    except OSError:
        os.replace(old, exe)
        raise
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    subprocess.Popen([exe, "--updated"] + ([] if show else ["--tray"]), env=env, close_fds=True,
                     creationflags=0x00000008 | 0x00000200)   # detached, new process group

# ---------- drawing helpers ----------
def find(pattern, exts):
    for d in (getattr(sys, "_MEIPASS", ""), os.path.dirname(os.path.abspath(sys.argv[0])), os.path.dirname(sys.executable), os.getcwd()):
        for p in sorted(glob.glob(os.path.join(d, pattern)) if d else []):
            if p.lower().endswith(exts):
                return p

FONT_FILE = find("font.*", (".otf", ".ttf"))
_fc = {}
def F(size, sc=S, bold=False, system=False):
    key = (size, sc, bold, system)
    if key not in _fc:
        f = None
        for n in ([] if system or not FONT_FILE else [FONT_FILE]) + ["segoeuib.ttf" if bold else "segoeui.ttf", "arial.ttf"]:
            try:
                f = ImageFont.truetype(n, int(size * sc), layout_engine=ImageFont.Layout.BASIC)
                break
            except OSError:
                pass
        _fc[key] = f or ImageFont.load_default(int(size * sc))
    return _fc[key]

_arc = {}
def has_ar(f):
    if id(f) not in _arc:
        def glyph(c):
            im = Image.new("L", (160, 160))
            ImageDraw.Draw(im).text((10, 10), c, font=f, fill=255)
            return im.tobytes()
        try:
            _arc[id(f)] = glyph("ﺏ") != glyph("")
        except Exception:
            _arc[id(f)] = False
    return _arc[id(f)]

def shape(s):
    if arabic_reshaper and re.search("[؀-ۿ]", s):
        return get_display(arabic_reshaper.reshape(s))
    return s

def txt(d, xy, s, size, fill, anchor="mm", sc=S, bold=False):
    f = F(size, sc, bold)
    if re.search("[؀-ۿ]", s) and not has_ar(f):
        f = F(size, sc, bold, True)
    d.text(xy, shape(s), font=f, fill=fill, anchor=anchor)
    return d.textlength(shape(s), font=f)

def ease(x):
    x = min(max(x, 0), 1)
    return 1 - (1 - x) ** 3

def level_color(v, th):
    if v is None:
        return th["sub"]
    return th["red"] if v <= 15 else th["amber"] if v <= 35 else th["good"]

def cap(d, cx, cy, ang, rr, w, fill):
    px, py = cx + rr * math.cos(math.radians(ang)), cy + rr * math.sin(math.radians(ang))
    d.ellipse((px - w / 2, py - w / 2, px + w / 2, py + w / 2), fill=fill)

_bg = {}
def background(tn):
    if tn not in _bg:
        th = THEMES[tn]
        g = Image.linear_gradient("L").resize((WW * S, HH * S))
        a, b = Image.new("RGBA", g.size, th["top"]), Image.new("RGBA", g.size, th["bottom"])
        _bg[tn] = Image.composite(b, a, g)
    return _bg[tn]

_mouse = {}
def mouse_img(tn):
    if tn not in _mouse:
        p = find("mouse*", (".png", ".jpg", ".jpeg", ".webp"))
        if not p:
            _mouse[tn] = None
            return None
        im = Image.open(p).convert("RGBA")
        k = min(176 * S / im.width, 80 * S / im.height)
        im = im.resize((int(im.width * k), int(im.height * k)), Image.LANCZOS)
        pad = 30 * S
        lay = Image.new("RGBA", (im.width + pad * 2, im.height + pad * 2), (0, 0, 0, 0))
        a = im.getchannel("A")
        if a.getextrema()[0] < 250:
            sh = Image.new("RGBA", lay.size, (0, 0, 0, 0))
            op = 90 if tn == "dark" else 60
            sh.paste(Image.new("RGBA", im.size, THEMES[tn]["shadow"] + (255,)), (pad, pad + 10 * S),
                     a.point(lambda v: v * op // 255))
            lay.alpha_composite(sh.filter(ImageFilter.GaussianBlur(10 * S)))
        lay.alpha_composite(im, (pad, pad))
        _mouse[tn] = lay
    return _mouse[tn]

_logo = []
def logo_img():
    if not _logo:
        p = find("app.*", (".png", ".jpg", ".jpeg", ".webp", ".ico"))
        lg = None
        if p:
            n = 30 * S
            lg = Image.open(p).convert("RGBA").resize((n, n), Image.LANCZOS)
            m = Image.new("L", lg.size, 0)
            ImageDraw.Draw(m).rounded_rectangle((0, 0, n - 1, n - 1), 8 * S, fill=255)
            lg.putalpha(ImageChops.multiply(lg.getchannel("A"), m))
        _logo.append(lg)
    return _logo[0]

def sc(*v):
    return tuple(x * S for x in v)

def draw_header(img, d, th, m):
    s = sc
    x = 20
    lg = logo_img()
    if lg:
        d.rounded_rectangle(s(19, 17, 51, 49), 9 * S, fill=th["line"])
        img.alpha_composite(lg, s(20, 18))
        x = 60
    w = txt(d, s(x, 33), "Attack Shark", 15, th["ink"], "lm", bold=True) / S
    d.rounded_rectangle(s(x + w + 7, 25, x + w + 39, 41), 8 * S, fill=th["pill"])
    txt(d, s(x + w + 23, 33), f"v{VERSION}", 9, th["sub"])
    label, dot = {"ok": ("متصل", th["good"]), "idle": ("خامل", th["amber"]),
                  "none": ("غير متصل", th["sub"])}[m["conn"]]
    tw = d.textlength(shape(label), font=F(10)) / S
    d.rounded_rectangle(s(WW - 20 - tw - 34, 21, WW - 20, 45), 12 * S, fill=th["pill"])
    d.ellipse(s(WW - 36, 29, WW - 28, 37), fill=dot)
    txt(d, s(WW - 42, 33), label, 10, th["sub"], "rm")

def draw_footer(d, th):
    s = sc
    ix = WW - 40
    d.rounded_rectangle(s(ix, 520, ix + 18, 538), 5 * S, outline=th["sub"], width=int(1.6 * S))
    d.ellipse(s(ix + 5, 525, ix + 13, 533), outline=th["sub"], width=int(1.6 * S))
    d.ellipse(s(ix + 13.5, 523, ix + 15.5, 525), fill=th["sub"])
    txt(d, s(ix - 7, 529), "@" + INSTAGRAM_USER, 10, th["sub"], "rm")

def build_base(tn, m):
    """Everything that does not move: drawn once per state change."""
    th = THEMES[tn]
    img = background(tn).copy()
    d = ImageDraw.Draw(img)
    s = sc
    draw_header(img, d, th, m)
    # ring track
    box = s(CX - R, CY - R, CX + R, CY + R)
    d.arc(box, 135, 405, fill=th["track"], width=T * S)
    for a in (135, 405):
        cap(d, CX * S, CY * S, a, (R - T / 2) * S, T * S, th["track"])
    mi = mouse_img(tn)
    if mi:
        img.alpha_composite(mi, (CX * S - mi.width // 2, (CY - 34) * S - mi.height // 2))
    # status
    txt(d, s(CX, 352), m["status"], 15, level_color(m["level"], th) if m["level"] is not None else th["ink"], bold=True)
    txt(d, s(CX, 376), m["sub"], 11, th["sub"])
    # cards
    for i, (title, val) in enumerate(m["cards"]):
        x0 = 20 + (1 - i) * 184   # first card on the right (RTL)
        d.rounded_rectangle(s(x0, 400, x0 + 176, 478), 16 * S, fill=th["card"], outline=th["line"], width=S)
        txt(d, s(x0 + 88, 423), title, 10.5, th["sub"])
        txt(d, s(x0 + 88, 452), val, 16, th["ink"], bold=True)
    draw_footer(d, th)
    return img.reduce(S)

def build_summary(tn, m, st):
    th = THEMES[tn]
    img = background(tn).copy()
    d = ImageDraw.Draw(img)
    s = sc
    draw_header(img, d, th, m)
    txt(d, s(WW - 20, 96), "الملخص", 17, th["ink"], "rm", bold=True)
    if st["dev"]:
        txt(d, s(20, 96), st["dev"], 10, th["sub"], "lm")
    for i, (title, val) in enumerate(st["cards"]):
        x0, y0 = 20 + (1 - i % 2) * 184, 116 + (i // 2) * 80
        d.rounded_rectangle(s(x0, y0, x0 + 176, y0 + 72), 16 * S, fill=th["card"], outline=th["line"], width=S)
        txt(d, s(x0 + 88, y0 + 22), title, 10, th["sub"])
        txt(d, s(x0 + 88, y0 + 49), val, 15, th["ink"], bold=True)
    txt(d, s(WW - 20, 294), "آخر الشحنات", 12, th["ink"], "rm", bold=True)
    d.rounded_rectangle(s(20, 306, WW - 20, 474), 16 * S, fill=th["card"], outline=th["line"], width=S)
    if not st["rows"]:
        txt(d, s(CX, 390), "ما فيه شحنات مسجّلة بعد", 11, th["sub"])
    for i, (day, frm, to, dur) in enumerate(st["rows"]):
        y = 323 + i * 33
        if i:
            d.line(s(36, y - 16.5, WW - 36, y - 16.5), fill=th["line"], width=S)
        txt(d, s(WW - 36, y), day, 11, th["ink"], "rm")
        txt(d, s(246, y), frm, 11, th["ink"], bold=True)
        d.line(s(222, y, 206, y), fill=th["sub"], width=int(1.4 * S))
        d.line(s(206, y, 211, y - 4), fill=th["sub"], width=int(1.4 * S))
        d.line(s(206, y, 211, y + 4), fill=th["sub"], width=int(1.4 * S))
        txt(d, s(176, y), to, 11, th["good"] if to.endswith("%") else th["accent"], bold=True)
        txt(d, s(36, y), dur, 10, th["sub"], "lm")
    txt(d, s(CX, 492), st["since"], 10, th["sub"])
    draw_footer(d, th)
    return img.reduce(S)

OV_CARD = (40, 150, 360, 410)
OV_BTN = (120, 340, 280, 378)

def overlay_img(tn, mode, title, sub):
    """Dimmed window + centred card for the update prompt / progress / error."""
    th = THEMES[tn]
    img = Image.new("RGBA", (WW * S, HH * S), ImageColor.getrgb(th["bottom"]) + (232,))
    d = ImageDraw.Draw(img)
    s = sc
    if mode == "info":    # what's new after an update: sub = lines joined by newlines
        d.rounded_rectangle(s(40, 120, 360, 410), 22 * S, fill=th["card"], outline=th["line"], width=S)
        d.ellipse(s(CX - 26, 146, CX + 26, 198), fill=th["good"])
        d.line(s(CX - 11, 172, CX - 3, 181, CX + 12, 162), fill="white", width=int(3.4 * S), joint="curve")
        txt(d, s(CX, 226), title, 16, th["ink"], bold=True)
        txt(d, s(CX, 250), "وش الجديد", 10.5, th["sub"])
        for i, line in enumerate(sub.splitlines()[:3]):
            y = 280 + i * 22
            d.ellipse(s(330, y - 2.5, 335, y + 2.5), fill=th["good"])
            txt(d, s(322, y), line, 11, th["ink"], "rm")
        d.rounded_rectangle(s(*OV_BTN), 19 * S, fill=th["accent"])
        txt(d, s(CX, 359), "تمام", 12, "white", bold=True)
        return img.reduce(S)
    d.rounded_rectangle(s(*OV_CARD), 22 * S, fill=th["card"], outline=th["line"], width=S)
    if mode in ("prompt", "error"):
        col = th["accent"] if mode == "prompt" else th["red"]
        d.ellipse(s(CX - 26, 180, CX + 26, 232), fill=col)
        if mode == "prompt":
            d.line(s(CX, 193, CX, 217), fill="white", width=int(3.2 * S))
            d.line(s(CX - 9, 209, CX, 218, CX + 9, 209), fill="white", width=int(3.2 * S), joint="curve")
        else:
            d.line(s(CX, 192, CX, 210), fill="white", width=int(3.4 * S))
            d.ellipse(s(CX - 2.4, 216, CX + 2.4, 221), fill="white")
        txt(d, s(CX, 262), title, 16, th["ink"], bold=True)
        txt(d, s(CX, 290), sub, 11, th["sub"])
        if mode == "prompt":
            d.rounded_rectangle(s(*OV_BTN), 19 * S, fill=th["accent"])
            txt(d, s(CX, 359), "تحديث الآن", 12, "white", bold=True)
        else:
            d.rounded_rectangle(s(*OV_BTN), 19 * S, fill=th["accent"])
            txt(d, s(CX, 359), "إعادة المحاولة", 12, "white", bold=True)
    else:
        txt(d, s(CX, 338), title, 16, th["ink"], bold=True)
        txt(d, s(CX, 366), sub, 11, th["sub"])
    return img.reduce(S)

PR = 46   # update progress ring radius

def progress_img(tn, pct, spin):
    """pct 0..100, or None while the size is unknown (spinner)."""
    th = THEMES[tn]
    z = (PR * 2 + 8) * S
    im = Image.new("RGBA", (z, z), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c, r, w = z / 2, PR * S, 8 * S
    box = (c - r, c - r, c + r, c + r)
    d.ellipse(box, outline=th["track"], width=w)
    if pct is None:
        a = spin * 6
        d.arc(box, a, a + 90, fill=th["accent"], width=w)
        ends = (a, a + 90)
    else:
        end = -90 + 360 * pct / 100
        if pct > 0:
            d.arc(box, -90, end, fill=th["accent"], width=w)
        ends = (-90, end) if pct > 0 else ()
    for a in ends:
        cap(d, c, c, a, r - w / 2, w, th["accent"])
    label = f"{pct}%" if pct is not None else "…"
    d.text((c, c), label, font=F(18, S, True), fill=th["ink"], anchor="mm")
    return im.reduce(S)

RZ = 2 * R + 4          # ring overlay image size (1x)
RC = RZ / 2

@lru_cache(maxsize=48)
def ring_img(level, col):
    lay = Image.new("RGBA", (RZ * S, RZ * S), (0, 0, 0, 0))
    if level >= 1:
        d = ImageDraw.Draw(lay)
        end = 135 + 270 * level / 100
        c = RC * S
        d.arc((c - R * S, c - R * S, c + R * S, c + R * S), 135, end, fill=col, width=T * S)
        for a in (135, end):
            cap(d, c, c, a, (R - T / 2) * S, T * S, col)
    return lay.reduce(S)

def comet_img(level, frac, peak):
    """Soft highlight running along the filled part; fades in and out at the
    ends so it never jumps."""
    span = 270 * level / 100
    if span < 24:
        return None
    env = math.sin(math.pi * frac) ** 0.9
    if env < 0.03:
        return None
    head = 135 + span * (0.04 + 0.92 * frac)
    tail = min(70, span * 0.5)
    a0 = max(135, head - tail)
    mid = R - T / 2
    xs, ys = [], []
    for k in range(13):
        a = math.radians(a0 + (head - a0) * k / 12)
        xs.append(RC + mid * math.cos(a))
        ys.append(RC + mid * math.sin(a))
    x0, y0 = int(min(xs) - T), int(min(ys) - T)
    x1, y1 = int(max(xs) + T) + 1, int(max(ys) + T) + 1
    m = Image.new("L", ((x1 - x0) * S, (y1 - y0) * S), 0)
    d = ImageDraw.Draw(m)
    box = ((RC - R - x0) * S, (RC - R - y0) * S, (RC + R - x0) * S, (RC + R - y0) * S)
    n = 36
    for i in range(n):          # later (brighter) segments overwrite: smooth ramp, no seams
        sa, ea = head - tail + tail * i / n, head - tail + tail * (i + 1) / n
        if ea <= 135:
            continue
        v = int(255 * peak * env * ((i + 1) / n) ** 1.8)
        d.arc(box, max(135, sa), ea + 0.6, fill=v, width=T * S)
    cap(d, (RC - x0) * S, (RC - y0) * S, head, mid * S, T * S, int(255 * peak * env))
    m = m.reduce(S)
    out = Image.new("RGBA", m.size, (255, 255, 255, 0))
    out.putalpha(m)
    return out, x0, y0

@lru_cache(maxsize=64)
def num_img(value, ink, sub, bolt, boltcol):
    lay = Image.new("RGBA", (220 * S, 70 * S), (0, 0, 0, 0))
    d = ImageDraw.Draw(lay)
    num = str(value) if value is not None else "--"
    f1, f2 = F(54), F(22)
    w1, w2 = d.textlength(num, font=f1), d.textlength("%", font=f2)
    bw = 22 * S if bolt else 0
    x0, y = 110 * S - (w1 + w2 + 4 * S + bw) / 2 + bw, 54 * S
    d.text((x0, y), num, font=f1, fill=ink, anchor="ls")
    d.text((x0 + w1 + 4 * S, y), "%", font=f2, fill=sub, anchor="ls")
    if bolt:
        bx, by = x0 - 14 * S, y - 22 * S
        pts = [(3, -13), (-7, 2), (-1, 2), (-3, 14), (7, -3), (1, -3)]
        d.polygon([(bx + px * S, by + py * S) for px, py in pts], fill=boltcol)
    return lay.reduce(S)

BW, BH = 104, 34

def button_img(kind, tn, spin=0):
    """idle/spin/done = refresh button, sum/back = summary toggle."""
    th = THEMES[tn]
    k, w, h = 4, BW, BH
    im = Image.new("RGBA", (w * k, h * k), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    second = kind in ("sum", "back")
    fill = th["pill"] if second else th["good"] if kind == "done" else th["accent"]
    fg = th["ink"] if second else "white"
    d.rounded_rectangle((0, 0, w * k - 1, h * k - 1), 17 * k, fill=fill)
    label = {"idle": "تحديث", "spin": "تحديث", "done": "تم", "sum": "الملخص", "back": "رجوع"}[kind]
    txt(d, ((w / 2 + 9) * k, h / 2 * k), label, 12, fg, sc=k, bold=True)
    ix, iy = 22, h / 2
    lw = int(2.2 * k)
    if kind == "done":
        d.line([((ix - 6) * k, iy * k), ((ix - 2) * k, (iy + 4) * k), ((ix + 6) * k, (iy - 5) * k)],
               fill=fg, width=int(2.4 * k), joint="curve")
    elif kind == "sum":
        for j, hh in enumerate((6, 11, 8)):
            x = (ix - 6 + j * 6) * k
            d.rounded_rectangle((x, (iy + 6 - hh) * k, x + 3 * k, (iy + 6) * k), k, fill=fg)
    elif kind == "back":
        d.line([((ix + 5) * k, iy * k), ((ix - 5) * k, iy * k)], fill=fg, width=lw)
        d.line([((ix - 5) * k, iy * k), ((ix - 1) * k, (iy - 4) * k)], fill=fg, width=lw)
        d.line([((ix - 5) * k, iy * k), ((ix - 1) * k, (iy + 4) * k)], fill=fg, width=lw)
    else:
        a = spin * 30
        d.arc(((ix - 7) * k, (iy - 7) * k, (ix + 7) * k, (iy + 7) * k), a + 40, a + 320, fill=fg, width=int(2.4 * k))
        ah = math.radians(a + 320)
        px, py = ix + 7 * math.cos(ah), iy + 7 * math.sin(ah)
        d.ellipse(((px - 2) * k, (py - 2) * k, (px + 2) * k, (py + 2) * k), fill=fg)
    return im.resize((w, h), Image.LANCZOS)

@lru_cache(maxsize=64)
def check_img(state, tn, spin=0):
    th = THEMES[tn]
    k, w, h = 4, CHK[2] - CHK[0], CHK[3] - CHK[1]
    im = Image.new("RGBA", (w * k, h * k), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, w * k - 1, h * k - 1), h * k // 2, fill=th["pill"])
    label, col = {None: ("تحقق من وجود تحديثات", th["sub"]), "spin": ("جاري التحقق", th["sub"]),
                  "latest": ("أنت على آخر إصدار", th["good"]), "fail": ("تعذّر التحقق", th["red"])}[state]
    tw = d.textlength(shape(label), font=F(9.5, k)) / k
    x0 = (w - tw - 16) / 2           # icon + gap + text, centred
    txt(d, ((x0 + 16 + tw / 2) * k, h / 2 * k), label, 9.5, col, sc=k)
    ix, iy, lw = x0 + 5.5, h / 2, int(1.6 * k)
    if state == "latest":
        d.line([((ix - 4) * k, iy * k), ((ix - 1) * k, (iy + 3) * k), ((ix + 4) * k, (iy - 3) * k)], fill=col, width=lw, joint="curve")
    elif state == "fail":
        d.line([((ix - 3) * k, (iy - 3) * k), ((ix + 3) * k, (iy + 3) * k)], fill=col, width=lw)
        d.line([((ix - 3) * k, (iy + 3) * k), ((ix + 3) * k, (iy - 3) * k)], fill=col, width=lw)
    else:
        a = spin * 30
        d.arc(((ix - 5) * k, (iy - 5) * k, (ix + 5) * k, (iy + 5) * k), a + 40, a + 320, fill=col, width=lw)
    return im.resize((w, h), Image.LANCZOS)

def tray_image(level, charging):
    k = 4
    th = THEMES["light"]
    im = Image.new("RGBA", (64 * k, 64 * k), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    col = level_color(level, th) if level is not None else "#9AA7B4"
    if CFG["pct"] and level is not None:
        d.rounded_rectangle((2 * k, 2 * k, 62 * k, 62 * k), 14 * k, fill=col)
        t = str(level)
        d.text((32 * k, 34 * k), t, font=F(42 if len(t) < 3 else 30, k, True), fill="white", anchor="mm")
        if charging:
            d.polygon([(54 * k, 4 * k), (44 * k, 20 * k), (50 * k, 20 * k), (47 * k, 32 * k), (58 * k, 14 * k), (52 * k, 14 * k)], fill="#FFE066", outline="#33414F")
    else:
        d.rounded_rectangle((16 * k, 10 * k, 48 * k, 61 * k), 6 * k, outline="#8F9DAB", width=4 * k)
        d.rounded_rectangle((26 * k, 3 * k, 38 * k, 10 * k), 2 * k, fill="#8F9DAB")
        if level:
            d.rounded_rectangle((21 * k, 58 * k - 45 * k * level / 100, 43 * k, 56 * k), 3 * k, fill=col)
        if charging:
            d.polygon([(34 * k, 20 * k), (24 * k, 38 * k), (31 * k, 38 * k), (28 * k, 52 * k), (40 * k, 32 * k), (33 * k, 32 * k)], fill="white", outline="#33414F")
    return im.resize((64, 64), Image.LANCZOS)

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
def startup_cmd():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --tray'
    return f'"{sys.executable.replace("python.exe", "pythonw.exe")}" "{os.path.abspath(sys.argv[0])}" --tray'

def startup_enabled():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, "AttackSharkBattery")
        return True
    except Exception:
        return False

def toggle_startup():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if startup_enabled():
            winreg.DeleteValue(k, "AttackSharkBattery")
        else:
            winreg.SetValueEx(k, "AttackSharkBattery", 0, winreg.REG_SZ, startup_cmd())

BTN, BTN2 = (20, 512), (132, 512)
CHK = (WW - 20 - 158, 52, WW - 20, 76)   # "check for updates" pill under the status pill   # refresh / summary buttons, top-left (1x)

def inside(e, box):
    return box[0] <= e.x <= box[2] and box[1] <= e.y <= box[3]

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        try:   # 1 ms timer resolution, otherwise Windows rounds frames to ~31 ms
            import ctypes
            ctypes.windll.winmm.timeBeginPeriod(1)
        except Exception:
            pass
        self.title(f"Attack Shark Battery v{VERSION}")
        self.geometry(f"{WW}x{HH}")
        self.resizable(False, False)
        ap = find("app.*", (".png", ".jpg", ".jpeg", ".webp", ".ico"))
        if ap:
            self.icon = ImageTk.PhotoImage(Image.open(ap).convert("RGBA").resize((64, 64), Image.LANCZOS))
            self.iconphoto(True, self.icon)
        self.q, self.cmd = queue.Queue(), queue.Queue()
        self.fallback, self.key, self.m, self.tn = None, None, None, None
        self.lvl, self.chg, self.col = None, False, "#888888"
        self.sh_from, self.sh_to, self.sh_t0, self.sh_dur = 0, 0, time.time() + .25, 1.0
        self.notified, self.seen_t, self.pkt_chg = {"low": False, "full": False}, 0, None
        self.bs, self.bt, self.bdone, self.bkey, self.bimgs = None, 0, True, None, {}
        self.ring_key, self.num_key, self.comet_key, self.comet_idx, self.cframes = None, None, None, -1, {}
        self.theme_check, self.base_ready, self.next_t, self.view, self.b2key = 0, None, 0, "main", None
        # update state
        self.upd, self.dismissed, self.ov, self.ov_key, self.ov_ready = None, set(), None, None, None
        self.ov_title = self.ov_sub = ""
        self.upd_pct, self.upd_shown, self.upd_stage, self.upd_err, self.pr_key = 0, 0.0, None, "", None
        self.cv = tk.Canvas(self, width=WW, height=HH, highlightthickness=0, bd=0)
        self.cv.pack()
        self.bg = self.cv.create_image(0, 0, anchor="nw")
        self.ring = self.cv.create_image(CX - RC, CY - RC, anchor="nw")
        self.comet = self.cv.create_image(0, 0, anchor="nw", state="hidden")
        self.num = self.cv.create_image(CX - 110, CY + 18, anchor="nw")
        self.btn = self.cv.create_image(*BTN, anchor="nw")
        self.btn2 = self.cv.create_image(*BTN2, anchor="nw")
        self.chk, self.chk_t, self.chk_key = None, 0, None
        self.chkb = self.cv.create_image(CHK[0], CHK[1], anchor="nw")
        self.ovbg = self.cv.create_image(0, 0, anchor="nw", state="hidden")
        self.ovpr = self.cv.create_image(CX - PR - 4, 236 - PR - 4, anchor="nw", state="hidden")
        b1 = (BTN[0], BTN[1], BTN[0] + BW, BTN[1] + BH)
        b2 = (BTN2[0], BTN2[1], BTN2[0] + BW, BTN2[1] + BH)
        ig = (WW - 150, 512, WW, 548)
        def targets():
            if self.ov in ("prompt", "error"):
                return {OV_BTN: self.start_update}
            if self.ov == "info":
                return {OV_BTN: self.close_overlay}
            if self.ov:
                return {}
            return {b1: self.refresh, b2: self.toggle_view, CHK: self.check_now,
                    ig: lambda: webbrowser.open(f"https://instagram.com/{INSTAGRAM_USER}")}
        def click(e):
            for box, fn in targets().items():
                if inside(e, box):
                    fn()
                    return
        self.cv.bind("<Button-1>", click)
        self.cv.bind("<Motion>", lambda e: self.cv.config(
            cursor="hand2" if any(inside(e, b) for b in targets()) else ""))
        self.tray = None
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        threading.Thread(target=self.ipc_server, daemon=True).start()
        if pystray:
            self.tray = pystray.Icon("attack_shark", tray_image(None, False), "Attack Shark", self.menu())
            self.tray.run_detached()
            if "--tray" in sys.argv:
                self.withdraw()
        self.apply_theme()
        threading.Thread(target=dongle_listener, daemon=True).start()
        threading.Thread(target=self.updater, daemon=True).start()
        self.after(6000, self.late_fallback)
        if "--updated" in sys.argv:
            self.after(1500, lambda: self.tray and self.tray.notify(
                f"تم التحديث إلى الإصدار {VERSION}", "Attack Shark"))
            self.show_overlay("info", f"تم التحديث إلى {VERSION}", "|".join(WHATS_NEW).replace("|", chr(10)))
        for ms in (3000, 15000):
            self.after(ms, self.clean_old)
        pv = CFG.get("pending_upd") or ""
        if pv and vtuple(pv) > vtuple(VERSION):     # update was requested before the app was closed
            self.after(400, lambda: self.on_update(pv))
        elif pv:
            CFG["pending_upd"] = ""
            save(CFG_FILE, CFG)
        self.poll()
        self.tick()

    # ----- theme -----
    def apply_theme(self):
        tn = theme_name()
        if tn == self.tn:
            return
        self.tn, self.key, self.ring_key, self.num_key, self.comet_key, self.bkey = tn, None, None, None, None, None
        self.b2key, self.ov_key, self.pr_key = None, None, None
        self.bimgs.clear()
        self.cv.config(bg=THEMES[tn]["bottom"])
        self.configure(bg=THEMES[tn]["bottom"])
        try:   # dark / light window title bar on Windows 10/11
            import ctypes
            self.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            v = ctypes.c_int(1 if tn == "dark" else 0)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(v), 4)
        except Exception:
            pass

    def menu(self):
        mk = lambda key, v: (lambda: self.setcfg(key, v))
        ck = lambda key, v: (lambda item: CFG[key] == v)
        sub = lambda title, key, vals, name: pystray.MenuItem(title, pystray.Menu(*[
            pystray.MenuItem(name(v), mk(key, v), checked=ck(key, v), radio=True) for v in vals]))
        pct = lambda v: "إيقاف" if v == 0 else f"{v}%"
        days = lambda v: {0: "إيقاف", 1: "قبل يوم", 2: "قبل يومين", 3: "قبل 3 أيام"}[v]
        def report():
            p = device_report()
            if p:
                os.startfile(p)
        return pystray.Menu(
            pystray.MenuItem("فتح", lambda: self.cmd.put("open"), default=True),
            pystray.MenuItem(lambda item: f"تحديث إلى الإصدار {self.upd}", lambda: self.cmd.put("do_update"),
                             visible=lambda item: bool(self.upd)),
            sub("تذكير ذكي بالشحن", "remind", (0, 1, 2, 3), days),
            sub("تنبيه انخفاض الشحن عند", "low", (0, 5, 10, 15, 20, 30), pct),
            sub("تنبيه امتلاء الشحن عند", "full", (0, 80, 90, 100), pct),
            sub("المظهر", "theme", ("auto", "light", "dark"),
                lambda v: {"auto": "تلقائي (حسب ويندوز)", "light": "فاتح", "dark": "داكن"}[v]),
            pystray.MenuItem("إظهار النسبة على الأيقونة", lambda: self.setcfg("pct", not CFG["pct"]), checked=lambda item: CFG["pct"]),
            pystray.MenuItem("التشغيل مع ويندوز", lambda: toggle_startup(), checked=lambda item: startup_enabled()),
            pystray.MenuItem("تقرير الأجهزة (لماوس غير مدعوم)", report),
            pystray.MenuItem("خروج", lambda: self.cmd.put("quit"), enabled=lambda item: not self.updating()))

    def setcfg(self, key, v):
        CFG[key] = v
        if key == "remind":
            CFG["reminded"] = 0
        save(CFG_FILE, CFG)
        self.notified = {"low": False, "full": False}
        self.cmd.put("redraw")

    def late_fallback(self):
        if LAST["level"] is None:
            threading.Thread(target=lambda: self.q.put(read_windows_battery()), daemon=True).start()

    def refresh(self):
        self.bs, self.bt, self.bdone = "spin", time.time(), True
        if LAST["level"] is None:  # no dongle data yet: ask Windows (slow)
            self.bdone = False
            def work():
                self.q.put(read_windows_battery())
                self.bdone = True
            threading.Thread(target=work, daemon=True).start()
        self.key = None

    def toggle_view(self):
        self.view = "summary" if self.view == "main" else "main"
        self.key = None
        self.poll(again=False)

    def on_change(self, chg):
        if self.pkt_chg and not chg and self.tray:
            self.tray.notify(f"تم فصل الشاحن. البطارية حوالي {LAST['level']}%", "Attack Shark: توقف الشحن")
        self.pkt_chg = chg

    # ----- updates -----
    def updater(self):
        time.sleep(2)
        while True:
            v = latest_version()
            if v and vtuple(v) > vtuple(VERSION):
                self.cmd.put(("update", v))
            time.sleep(600)

    def clean_old(self):
        if getattr(sys, "frozen", False):
            folder = os.path.dirname(sys.executable)
            leftovers = [sys.executable + ".old"]
            if self.upd_stage is None:      # half download from an app that was killed
                leftovers.append(os.path.join(folder, "AttackSharkBattery.new.exe"))
            for f in leftovers:
                try:
                    os.remove(f)
                except OSError:
                    pass

    def updating(self):
        return self.ov == "updating"

    def on_close(self):
        if self.updating():          # an interrupted update would leave a half-written file
            self.bell()
            return
        if self.tray:
            self.withdraw()
        else:
            self.quit_app()

    def ipc_server(self):
        """A second copy of the app connects here and asks this one to show itself."""
        import socket
        try:
            srv = socket.socket()
            srv.bind(("127.0.0.1", IPC_PORT))
            srv.listen(2)
        except OSError:
            return
        while True:
            try:
                c, _ = srv.accept()
                c.close()
                self.cmd.put("open")
            except OSError:
                time.sleep(1)

    def visible(self):
        return self.state() == "normal" and self.winfo_viewable()

    def on_update(self, v):
        first = self.upd != v
        self.upd = v
        if CFG.get("pending_upd") != v:     # remember it, so a restart cannot skip the update
            CFG["pending_upd"] = v
            save(CFG_FILE, CFG)
        if first and self.tray:
            self.tray.update_menu()
        if CFG.get("upd_notified") != v and self.tray and not user_busy():
            CFG["upd_notified"] = v
            save(CFG_FILE, CFG)
            self.tray.notify(f"الإصدار {v} متوفر ولازم تحدّث التطبيق.", "Attack Shark: تحديث مطلوب")
        # mandatory: bring the window up (not in the middle of a full-screen game)
        if not self.visible() and v not in self.dismissed and not user_busy():
            self.deiconify(); self.lift()
        self.after(300, self.offer_update)

    def offer_update(self):
        if self.upd and self.upd not in self.dismissed and not self.ov and self.visible():
            self.show_overlay("prompt", "تحديث مطلوب", f"الإصدار {self.upd} متوفر، لازم تحدّث عشان تكمل")

    def dismiss(self):   # only used when running the .py during development
        self.dismissed.add(self.upd)
        self.close_overlay()

    def check_now(self):
        if self.chk == "spin":
            return
        self.chk, self.chk_t = "spin", time.time()
        def work():
            v = latest_version()
            time.sleep(max(0, 0.8 - (time.time() - self.chk_t)))   # let the spinner be seen
            self.cmd.put(("checked", v))
        threading.Thread(target=work, daemon=True).start()

    def on_checked(self, v):
        self.chk_t = time.time()
        if v is None:
            self.chk = "fail"
        elif vtuple(v) > vtuple(VERSION):
            self.chk = None
            self.on_update(v)
        else:
            self.chk = "latest"

    def show_overlay(self, mode, title, sub):
        self.ov, self.ov_title, self.ov_sub = mode, title, sub

    def close_overlay(self):
        self.ov = None

    def start_update(self):
        if not getattr(sys, "frozen", False):   # running the .py: just open the release page
            webbrowser.open(f"https://github.com/{GITHUB_REPO}/releases/latest")
            self.dismiss()
            return
        v = self.upd
        self.upd_pct, self.upd_shown, self.upd_stage = 0, 0.0, "download"
        self.show_overlay("updating", "جاري التحديث", f"تنزيل الإصدار {v}")
        new = os.path.join(os.path.dirname(sys.executable), "AttackSharkBattery.new.exe")
        def prog(f):
            self.upd_pct = None if f is None else int(f * 100)
        def work():
            try:
                download(EXE_URL, new, prog)
                self.upd_pct, self.upd_stage = 100, "install"
            except Exception as e:
                try:
                    os.remove(new)
                except OSError:
                    pass
                self.upd_err, self.upd_stage = str(e)[:60], "error"
        threading.Thread(target=work, daemon=True).start()

    def finish_update(self):
        new = os.path.join(os.path.dirname(sys.executable), "AttackSharkBattery.new.exe")
        try:
            install_and_restart(new, True)
        except Exception:
            self.upd_stage = None
            self.show_overlay("error", "تعذّر التحديث", "ما قدرت أستبدل الملف، جرّب مرة ثانية")
            return
        self.quit_app()

    def quit_app(self):
        self.tray and self.tray.stop()
        self.destroy()

    # ----- loop -----
    def poll(self, again=True):
        try:
            while True:
                self.fallback = self.q.get_nowait()
        except queue.Empty:
            pass
        try:
            while True:
                c = self.cmd.get_nowait()
                if c == "open":
                    self.deiconify(); self.lift()
                    self.after(300, self.offer_update)
                elif c == "redraw":
                    self.tn = None
                elif c == "do_update":
                    self.deiconify(); self.lift()
                    if self.upd and self.ov != "updating":
                        self.start_update()
                elif isinstance(c, tuple) and c[0] == "update":
                    self.on_update(c[1])
                elif isinstance(c, tuple) and c[0] == "checked":
                    self.on_checked(c[1])
                elif not self.updating():
                    self.quit_app(); return
        except queue.Empty:
            pass
        now = time.time()
        if now - self.theme_check > 5 or self.tn is None:
            self.theme_check = now
            self.apply_theme()
        if LAST["t"] != self.seen_t and LAST["level"] is not None:
            self.seen_t = LAST["t"]
            chg = int(LAST.get("status", 1) != 1)
            if record(LAST["t"], LAST["level"], chg):
                self.on_change(chg)
        m = model(now, self.fallback)
        st = summary(now) if self.view == "summary" else None
        key = (self.tn, self.view, json.dumps([m, st], ensure_ascii=False))
        if key != self.key:
            self.key, self.m = key, m
            th = THEMES[self.tn]
            tn, view = self.tn, self.view
            def work():
                self.base_ready = build_summary(tn, m, st) if view == "summary" else build_base(tn, m)
            threading.Thread(target=work, daemon=True).start()
            lvl = m["level"]
            if lvl is not None and lvl != self.sh_to:
                self.sh_from, self.sh_to, self.sh_t0 = self.cur_shown(now), lvl, max(now, self.sh_t0)
                self.sh_dur = 0.6 + 0.6 * abs(lvl - self.sh_from) / 100
            self.lvl, self.chg, self.col = lvl, m["chg"], level_color(lvl, th)
            if self.tray:
                self.tray.icon = tray_image(lvl, m["chg"])
                self.tray.title = (f"Attack Shark: {lvl}%" + (" ⚡" if m["chg"] else "")) if lvl is not None else "Attack Shark"
        self.notify(m["level"], m["chg"])
        self.remind(m)
        if again:
            self.after(1000, self.poll)

    def notify(self, lvl, chg):
        if lvl is None or not self.tray or time.time() - LAST["t"] > 600:
            return
        low, full = CFG["low"], CFG["full"]
        if low and lvl < low and not chg and not self.notified["low"] and (lvl <= 5 or not user_busy()):
            self.notified["low"] = True
            self.tray.notify(f"بطارية الماوس وصلت {lvl}%، اشحنه قريباً", "Attack Shark: البطارية منخفضة")
        elif lvl >= low + 5:
            self.notified["low"] = False
        if full and chg and lvl >= min(full, 97) and not self.notified["full"]:
            self.notified["full"] = True
            self.tray.notify(f"الماوس وصل تقريباً {lvl}%", "Attack Shark: الشحن قارب على الاكتمال")
        elif not chg or lvl < full - 10:
            self.notified["full"] = False

    def remind(self, m):
        """Smart reminder: warn ahead of time, once per discharge, never mid-game."""
        days = CFG.get("remind", 2)
        left = m.get("left_h")
        if not days or not self.tray or left is None or m["chg"] or left > days * 24:
            return
        if CFG.get("reminded") == m["cycle"] or time.time() - LAST["t"] > 3600 or user_busy():
            return
        CFG["reminded"] = m["cycle"]
        save(CFG_FILE, CFG)
        self.tray.notify(f"باقي تقريباً {fmt(left)} على بطارية الماوس ({m['level']}%). "
                         "اشحنه الليلة عشان ما يفصل عليك.", "Attack Shark: تذكير بالشحن")

    def cur_shown(self, now):
        return self.sh_from + (self.sh_to - self.sh_from) * ease((now - self.sh_t0) / self.sh_dur)

    def set_btn(self, kind, spin=0):
        if (kind, spin) != self.bkey:
            self.bkey = (kind, spin)
            if self.bkey not in self.bimgs:
                self.bimgs[self.bkey] = ImageTk.PhotoImage(button_img(kind, self.tn, spin))
            self.cv.itemconfig(self.btn, image=self.bimgs[self.bkey])

    def tick_overlay(self, now):
        if self.upd_stage == "install" and self.upd_shown >= 99:   # let the ring reach 100% first
            self.upd_stage = "restart"
            self.show_overlay("updating", "جاري التحديث", "تثبيت وإعادة تشغيل")
            self.after(700, self.finish_update)
        elif self.upd_stage == "error":
            self.upd_stage = None
            self.show_overlay("error", "تعذّر التحديث", "تأكد من الإنترنت وجرّب مرة ثانية")
        if not self.ov:
            if self.ov_key:
                self.ov_key = self.pr_key = None
                self.cv.itemconfig(self.ovbg, state="hidden")
                self.cv.itemconfig(self.ovpr, state="hidden")
            return
        ok = (self.tn, self.ov, self.ov_title, self.ov_sub)
        if ok != self.ov_key:
            self.ov_key = ok
            self.ov_photo = ImageTk.PhotoImage(overlay_img(*ok))
            self.cv.itemconfig(self.ovbg, image=self.ov_photo, state="normal")
            self.cv.tag_raise(self.ovbg)
            self.cv.tag_raise(self.ovpr)
        if self.ov == "updating":
            p = self.upd_pct
            if p is None:
                pk = (None, int(now * 60) % 60)
            else:
                self.upd_shown += (p - self.upd_shown) * 0.18
                pk = (int(round(self.upd_shown)), 0)
            if pk != self.pr_key:
                self.pr_key = pk
                self.pr_photo = ImageTk.PhotoImage(progress_img(self.tn, *pk))
                self.cv.itemconfig(self.ovpr, image=self.pr_photo, state="normal")
        else:
            self.cv.itemconfig(self.ovpr, state="hidden")

    def tick(self):
        now = time.time()
        if self.base_ready is not None:
            self.base, self.base_ready = ImageTk.PhotoImage(self.base_ready), None
            self.cv.itemconfig(self.bg, image=self.base)
        main = self.view == "main"
        for it in (self.ring, self.num):
            self.cv.itemconfig(it, state="normal" if main else "hidden")
        if self.m and main and self.winfo_viewable():
            th = THEMES[self.tn]
            have = self.lvl is not None
            shown = self.cur_shown(now) if have else 0
            settled = abs(shown - self.sh_to) < 0.01
            q = int(round(shown))
            rk = (q, self.col)
            if rk != self.ring_key:
                self.ring_key = rk
                self.ring_photo = ImageTk.PhotoImage(ring_img(q, self.col))
                self.cv.itemconfig(self.ring, image=self.ring_photo)
            nk = (q if have else None, th["ink"], th["sub"], self.chg, th["good"])
            if nk != self.num_key:
                self.num_key = nk
                self.num_photo = ImageTk.PhotoImage(num_img(*nk))
                self.cv.itemconfig(self.num, image=self.num_photo)
            # moving highlight: frames are drawn once, then reused every cycle
            ck = (q, self.chg, self.tn)
            if ck != self.comet_key:
                self.comet_key, self.comet_idx, self.cframes = ck, -1, {}
            if have and settled:
                cyc, n = (1.8, 90) if self.chg else (3.2, 160)
                idx = int((now % cyc) / cyc * n)
                if idx != self.comet_idx:
                    self.comet_idx = idx
                    if idx not in self.cframes:
                        r = comet_img(q, idx / n, th["glow"] * (1.35 if self.chg else 1))
                        self.cframes[idx] = r and (ImageTk.PhotoImage(r[0]), r[1], r[2])
                    fr = self.cframes[idx]
                    if fr:
                        self.cv.coords(self.comet, CX - RC + fr[1], CY - RC + fr[2])
                        self.cv.itemconfig(self.comet, image=fr[0], state="normal")
                    else:
                        self.cv.itemconfig(self.comet, state="hidden")
            else:
                self.comet_idx = -1
                self.cv.itemconfig(self.comet, state="hidden")
        else:
            self.comet_idx = -1
            self.cv.itemconfig(self.comet, state="hidden")
        if self.bs == "spin":
            if self.bdone and now - self.bt > 0.9:
                self.bs, self.bt = "done", now
            self.set_btn("spin", int((now - self.bt) * 14) % 12)
        elif self.bs == "done":
            if now - self.bt > 1.0:
                self.bs = None
            self.set_btn("done")
        else:
            self.set_btn("idle")
        b2 = ("sum" if main else "back", self.tn)
        if b2 != self.b2key:
            self.b2key = b2
            self.b2_photo = ImageTk.PhotoImage(button_img(b2[0], self.tn))
            self.cv.itemconfig(self.btn2, image=self.b2_photo)
        if self.chk in ("latest", "fail") and now - self.chk_t > 2.5:
            self.chk = None
        ck = (self.chk, int((now - self.chk_t) * 14) % 12 if self.chk == "spin" else 0, self.tn)
        if ck != self.chk_key:
            self.chk_key = ck
            self.chk_photo = ImageTk.PhotoImage(check_img(self.chk, self.tn, ck[1]))
            self.cv.itemconfig(self.chkb, image=self.chk_photo)
        self.tick_overlay(now)
        self.next_t = max(self.next_t + 1 / 60, now - 0.05)
        self.after(max(1, int((self.next_t - time.time()) * 1000)), self.tick)

IPC_PORT = 47653

def single_instance():
    """Returns a mutex handle, or None if the app is already running (that copy is
    then brought to the front). After an update the new copy waits for the old one."""
    import ctypes, socket
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.restype = ctypes.c_void_p
    deadline = time.time() + (25 if "--updated" in sys.argv else 0)
    while True:
        h = k.CreateMutexW(None, False, r"Local\AttackSharkBattery")
        if ctypes.get_last_error() != 183:          # 183 = already exists
            return h or True
        k.CloseHandle(ctypes.c_void_p(h))
        if time.time() >= deadline:
            try:
                socket.create_connection(("127.0.0.1", IPC_PORT), timeout=2).close()
            except OSError:
                pass
            return None
        time.sleep(0.5)

if __name__ == "__main__":
    _mutex = single_instance()
    if _mutex is None:
        sys.exit(0)
    App().mainloop()
