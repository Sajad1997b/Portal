#!/usr/bin/env python3
"""بازرمزگذاری داده‌ی هر معرف با کلید مخصوص خودش (برای پنل ایستا روی GitHub Pages؛ بدون سرور).

ورودی: مخزن داده (رمزشده با MASTER_KEY، همان‌که برنامه‌ی دسکتاپ منتشر می‌کند).
خروجی: site/d/<pid>/data.bin و site/d/<pid>/f/<h>.bin (AES-GCM با کلید همان معرف) + site/d/keys.enc
(کلیدها، رمزشده با MASTER_KEY؛ فقط پنل مدیر می‌تواند بخواند). کلیدها در state/keys.enc می‌مانند تا لینک‌ها ثابت بمانند.
"""
import base64, hashlib, hmac, json, os, re, secrets, time
from pathlib import Path
from urllib.parse import quote

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import pubcrypto as pc

STATE, OUT, WEL, LNK, TGC = Path("state"), Path("site/d"), Path("welcome"), Path("links"), Path("tg")
ADMIN_TG = "_admin"  # کلید آیدی تلگرام مدیر داخل tg/config.enc (معرف‌ها uid تصادفی دارند و با آن قاطی نمی‌شود)
TG_TTL = 14 * 86400      # اعتبار مجوز ارسال تلگرام؛ هر ۵ روز یک‌بار حتی بدون تغییر داده دوباره ساخته می‌شود
TG_REFRESH = 5 * 86400
LOG_TTL = 14 * 86400     # اعتبار مجوز ارسال لاگ (هر ۵ روز یک‌بار تازه می‌شود)


def env(k, d=""):
    return os.environ.get(k, d)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def derive(key: bytes, info: str) -> bytes:  # همان HKDF پنل (salt خالی)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(key)


def seal(key: bytes, info: str, raw: bytes) -> bytes:
    iv = os.urandom(12)
    return iv + AESGCM(derive(key, info)).encrypt(iv, raw, None)


class Src:
    def __init__(self, repo, branch, token):
        self.api, self.branch, self.s = f"https://api.github.com/repos/{repo}", branch, requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "portal"})

    def _get(self, url, accept, **kw):
        for i in range(1, 5):
            try:
                r = self.s.get(url, headers={"Accept": accept}, timeout=(15, 180), **kw)
                if r.status_code < 500:
                    r.raise_for_status()
                    return r
            except requests.ConnectionError:
                pass
            time.sleep(2 * i)
        raise RuntimeError(f"GitHub unreachable: {url}")

    def get(self, path):
        return self._get(f"{self.api}/contents/{quote(path)}", "application/vnd.github.raw+json", params={"ref": self.branch}).content

    def head(self):
        return self._get(f"{self.api}/commits/{quote(self.branch)}", "application/vnd.github.sha").text.strip()


def download(src, uid, row, kind, info) -> bytes:
    ext, n = info["e"], int(info.get("c") or 1)
    if n <= 1:
        return pc.decrypt_bytes(MK, pc.purpose_for_file(uid, row, kind, ext), src.get(pc.file_blob_name(MK, uid, row, kind, ext)))
    raw = b"".join(pc.decrypt_bytes(MK, pc.purpose_for_chunk(uid, row, kind, ext, i, n),
                                    src.get(pc.file_chunk_name(MK, uid, row, kind, ext, i))) for i in range(n))
    if info.get("s") and len(raw) != int(info["s"]):
        raise ValueError("حجم فایل سرهم‌شده نمی‌خواند")
    return raw


def write(path: str, blob: bytes):
    p = OUT / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(blob)


def wopen(info: str, blob: bytes) -> bytes:
    """بازکردن فایل‌های پوشه‌ی welcome (AES-GCM با کلید مشتق‌شده از MASTER_KEY؛ همان‌طور که پنل مدیر می‌نویسد)."""
    return AESGCM(derive(pc._master_bytes(MK), info)).decrypt(blob[:12], blob[12:], None)


def load_welcome():
    """پیام‌های خوشامد را (اگر مدیر ساخته باشد) می‌خواند. None = تنظیمی نیست ← پنل پیام کوتاه قدیمی را نشان می‌دهد."""
    f = WEL / "config.enc"
    if not f.exists():
        return None
    try:
        msgs = json.loads(wopen("welcome:cfg", f.read_bytes())).get("msgs", [])
    except Exception as e:
        print("⚠️ پیام‌های خوشامد خوانده نشد:", type(e).__name__)
        return None
    imgs = {}
    for m in msgs:
        i = str(m.get("img") or "")
        if re.fullmatch(r"[0-9a-f]{1,16}", i) and i not in imgs:
            try:
                imgs[i] = wopen(f"welcome:img:{i}", (WEL / f"i-{i}.enc").read_bytes())
            except Exception as e:
                print(f"⚠️ عکس پیام {i} خوانده نشد:", type(e).__name__)
    return msgs, imgs


def welcome_for(uid, pid, key, wl):
    """پیام‌های مخصوص یک معرف؛ عکس‌ها با کلید خودش دوباره رمز می‌شوند."""
    if wl is None:
        return None
    msgs, imgs = wl
    out = []
    for m in msgs:
        if not m.get("on"):
            continue
        to = m.get("to", "all")
        if to != "all" and uid not in (to if isinstance(to, list) else []):
            continue
        try:
            secs = min(60, max(1, int(m.get("secs") or 4)))
        except (TypeError, ValueError):
            secs = 4
        o = {
            "id": str(m.get("id", ""))[:32],
            "title": str(m.get("title") or "")[:200],
            "text": str(m.get("text") or "")[:4000],
            "mode": "manual" if m.get("mode") == "manual" else "auto",
            "secs": secs,
            "show": "once" if m.get("show") == "once" else "always",
            "rev": int(m.get("rev") or 0),
        }
        i = str(m.get("img") or "")
        if i in imgs:
            h = hmac.new(key, f"welcome:{i}".encode(), hashlib.sha256).hexdigest()[:32]
            write(f"{pid}/f/{h}.bin", seal(key, "file:" + h, imgs[i]))
            o["h"] = h
        out.append(o)
    return out


def pack_files(src, obj, fuid, key, pid, tag) -> int:
    """فایل‌های دانشجوهای یک شیء معرف را با کلید خودش دوباره رمز می‌کند و h/c را در obj می‌گذارد."""
    n = 0
    for lst in ("students", "archive"):
        for s in obj.get(lst, []):
            for kind, entries in (s.get("files") or {}).items():
                for f in entries:
                    h = hmac.new(key, f"{tag}{s['row']}:{kind}:{f.get('e')}".encode(), hashlib.sha256).hexdigest()[:32]
                    try:
                        write(f"{pid}/f/{h}.bin", seal(key, "file:" + h, download(src, fuid, s["row"], kind, f)))
                        f["h"], f["c"] = h, 1
                        n += 1
                    except requests.HTTPError:
                        print(f"⚠️ فایل {kind} ردیف {s['row']} در مخزن نیست؛ رد شد.")
    return n


def load_links():
    """تنظیمات مدیریت لینک‌ها (از پنل مدیر): rot = {uid: شماره‌ی درخواست تعویض کلید}، off = معرف‌های غیرفعال موقت.
    lf = شماره‌ی «درخواست ارسال فوری لاگ» از پنل مدیر/برنامه (هر معرف در اولین باز کردن پنل، لاگش را می‌فرستد).
    اگر فایل هست ولی خوانده نشد، اجرا متوقف می‌شود (نسخه‌ی قبلی سایت می‌ماند)؛ وگرنه معرفِ غیرفعال بی‌صدا فعال می‌شد."""
    f = LNK / "config.enc"
    if not f.exists():
        return {}, set(), 0
    try:
        c = json.loads(wopen("links:cfg", f.read_bytes()))
    except Exception as e:
        raise SystemExit(f"links/config.enc خوانده نشد ({type(e).__name__}); برای امنیت اجرا متوقف شد.")
    try:
        lf = int(c.get("lf") or 0)
    except (TypeError, ValueError):
        lf = 0
    return {str(u): v for u, v in (c.get("rot") or {}).items()}, {str(u) for u in (c.get("off") or [])}, lf


def load_tg():
    """آیدی عددی تلگرام معرف‌ها (از پنل مدیر) + تنظیمات ارسال. {} = قابلیت خاموش است.
    خطا فقط قابلیت را خاموش می‌کند (چیزی را بازتر نمی‌کند)، پس اجرا متوقف نمی‌شود."""
    need = [env(k) for k in ("TG_SIGN_KEY", "TG_DISPATCH_TOKEN", "TG_SEND_REPO", "TG_BOT_USER")]
    f = TGC / "config.enc"
    if not all(need) or not f.exists():
        return {}
    try:
        ids = json.loads(wopen("tg:cfg", f.read_bytes())).get("ids") or {}
    except Exception as e:
        print("⚠️ آیدی‌های تلگرام خوانده نشد:", type(e).__name__)
        return {}
    return {str(u): int(c) for u, c in ids.items() if re.fullmatch(r"\d{5,15}", str(c))}


def tg_block(uid, ums_uid, chat):
    """بخش tg داخل data.bin یک معرف: مجوز امضاشده + اطلاعات لازم برای شروع workflow ارسال."""
    x = int(time.time()) + TG_TTL
    sig = hmac.new(env("TG_SIGN_KEY").encode(), f"{uid}|{ums_uid}|{chat}|{x}".encode(), hashlib.sha256).hexdigest()
    return {"repo": env("TG_SEND_REPO"), "tok": env("TG_DISPATCH_TOKEN"), "bot": env("TG_BOT_USER").lstrip("@"),
            "t": {"u": uid, "m": ums_uid, "c": chat, "x": x, "s": sig}}


def log_enabled() -> bool:
    return all(env(k) for k in ("LOG_SIGN_KEY", "LOG_DISPATCH_TOKEN", "LOG_REPO"))


def log_block(uid):
    """بخش lg داخل data.bin یک معرف: مجوز امضاشده برای فرستادن لاگ به مخزن لاگ (workflow_dispatch)."""
    x = int(time.time()) + LOG_TTL
    sig = hmac.new(env("LOG_SIGN_KEY").encode(), f"{uid}|{x}".encode(), hashlib.sha256).hexdigest()
    return {"repo": env("LOG_REPO"), "tok": env("LOG_DISPATCH_TOKEN"), "u": uid, "x": x, "s": sig}


def flag(changed: bool):
    if env("GITHUB_OUTPUT"):
        Path(env("GITHUB_OUTPUT")).open("a").write(f"changed={'true' if changed else 'false'}\n")


def main() -> int:
    global MK
    MK = env("MASTER_KEY")
    src = Src(env("DATA_REPO"), env("DATA_BRANCH", "main"), env("DATA_TOKEN"))
    force = env("FORCE") == "1"
    rotate = {x.strip() for x in env("ROTATE").split(",") if x.strip()}
    STATE.mkdir(exist_ok=True)
    sha, sf = src.head(), STATE / "state.json"
    tg_ids = load_tg()
    old = json.loads(sf.read_text()) if sf.exists() else {}
    fresh = not (tg_ids or log_enabled()) or time.time() - float(old.get("t") or 0) < TG_REFRESH
    if not force and not rotate and old.get("sha") == sha and fresh:
        print("داده‌ی مخزن تغییری نکرده؛ کاری لازم نیست.")
        flag(False)
        return 0

    accounts = pc.decrypt_json(MK, pc.PURPOSE_ACCOUNTS, src.get(pc.accounts_path())).get("accounts", {})
    names, ums_of = {}, {}
    for a in accounts.values():
        names.setdefault(a["uid"], a.get("advisor", ""))
        if a.get("ums_uid"):
            ums_of.setdefault(a["uid"], a["ums_uid"])
    kf = STATE / "keys.enc"
    keys = pc.decrypt_json(MK, "portal-keys", kf.read_bytes()).get("advisors", {}) if kf.exists() else {}
    lk_rot, lk_off, lk_flush = load_links()
    for uid, name in names.items():
        rot = "all" in rotate or uid in rotate or (name and name in rotate)
        want = lk_rot.get(uid)  # درخواست تعویض از پنل مدیر؛ تا وقتی rot ثبت‌شده‌ی کلید با آن برابر نشده، کلید عوض می‌شود
        if want and keys.get(uid, {}).get("rot") != want:
            rot = True
        if uid not in keys or rot:
            keys[uid] = {"uid": uid, "pid": secrets.token_hex(6), "key": b64(secrets.token_bytes(32))}
            print("کلید جدید:", name or uid)
        if want:
            keys[uid]["rot"] = want
        keys[uid]["name"] = name
        keys[uid]["off"] = uid in lk_off
    keys = {u: e for u, e in keys.items() if u in names}  # معرف حذف‌شده ← کلید و داده‌اش هم حذف

    wl = load_welcome()
    for uid, e in keys.items():
        key = base64.urlsafe_b64decode(e["key"] + "==")
        if e.get("off"):  # غیرفعال موقت: فقط یک پیام کوتاه می‌ماند؛ نه اطلاعات دانشجو و نه فایل‌ها. کلید و لینک سر جایشان می‌مانند.
            write(f"{e['pid']}/data.bin", seal(key, "data", json.dumps({"v": 2, "disabled": True, "advisor": e["name"]}, ensure_ascii=False).encode()))
            print(f"{e['name'] or uid}: غیرفعال موقت (داده‌ای منتشر نشد)")
            continue
        try:
            obj = pc.decrypt_json(MK, pc.purpose_for_advisor(uid), src.get(pc.advisor_file_name(MK, uid)))
        except requests.HTTPError:
            print(f"⚠️ فایل معرف «{e['name']}» در مخزن نیست؛ رد شد.")
            continue
        n = pack_files(src, obj, uid, key, e["pid"], "")
        # دانشجوهای دانشگاه علوم پزشکی (شیء جدا با شناسه‌ی uid.ums) داخل همان data.bin معرف می‌روند
        ums_uid = ums_of.get(uid)
        if ums_uid:
            try:
                uo = pc.decrypt_json(MK, pc.purpose_for_advisor(ums_uid), src.get(pc.advisor_file_name(MK, ums_uid)))
                n_u = pack_files(src, uo, ums_uid, key, e["pid"], "ums:")  # پیشوند ums: تا شماره‌ردیف‌ها با اراک قاطی نشود
                obj["ums"] = {"students": uo.get("students", []), "archive": uo.get("archive", []), "layout": uo.get("layout") or {"groups": []}}
                print(f"  علوم پزشکی: {len(obj['ums']['students'])} دانشجو، {n_u} فایل")
            except requests.HTTPError:
                print(f"⚠️ فایل علوم پزشکیِ معرف «{e['name']}» در مخزن نیست؛ رد شد.")
        if tg_ids.get(uid):
            obj["tg"] = tg_block(uid, ums_of.get(uid, ""), tg_ids[uid])
        if log_enabled():
            obj["lg"] = log_block(uid)
            if lk_flush:
                obj["lf"] = lk_flush
        w = welcome_for(uid, e["pid"], key, wl)
        if w is not None:
            obj["welcome"] = w
        write(f"{e['pid']}/data.bin", seal(key, "data", json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()))
        print(f"{e['name'] or uid}: {len(obj.get('students', []))} دانشجو، {n} فایل")

    kf.write_bytes(pc.encrypt_json(MK, "portal-keys", {"advisors": keys}))  # نسخه‌ی state: فقط کلیدها
    pub = {"advisors": keys}
    if tg_ids.get(ADMIN_TG):  # مجوز ارسال تلگرامِ خودِ مدیر؛ فقط پنل مدیر (با MASTER_KEY) می‌تواند keys.enc را بخواند
        pub["tg"] = tg_block(ADMIN_TG, "", tg_ids[ADMIN_TG])
    write("keys.enc", pc.encrypt_json(MK, "portal-keys", pub))
    sf.write_text(json.dumps({"sha": sha, "t": time.time()}))
    flag(True)
    return 0


MK = ""
if __name__ == "__main__":
    raise SystemExit(main())
