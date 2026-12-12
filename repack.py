#!/usr/bin/env python3
"""بازرمزگذاری داده‌ی هر معرف با کلید مخصوص خودش (برای پنل ایستا روی GitHub Pages؛ بدون سرور).

ورودی: مخزن داده (رمزشده با MASTER_KEY، همان‌که برنامه‌ی دسکتاپ منتشر می‌کند).
خروجی: site/d/<pid>/data.bin و site/d/<pid>/f/<h>.bin (AES-GCM با کلید همان معرف) + site/d/keys.enc
(کلیدها، رمزشده با MASTER_KEY؛ فقط پنل مدیر می‌تواند بخواند). کلیدها در state/keys.enc می‌مانند تا لینک‌ها ثابت بمانند.
"""
import base64, hashlib, hmac, json, os, secrets, time
from pathlib import Path
from urllib.parse import quote

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import pubcrypto as pc

STATE, OUT = Path("state"), Path("site/d")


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
    if not force and not rotate and sf.exists() and json.loads(sf.read_text()).get("sha") == sha:
        print("داده‌ی مخزن تغییری نکرده؛ کاری لازم نیست.")
        flag(False)
        return 0

    accounts = pc.decrypt_json(MK, pc.PURPOSE_ACCOUNTS, src.get(pc.accounts_path())).get("accounts", {})
    names = {}
    for a in accounts.values():
        names.setdefault(a["uid"], a.get("advisor", ""))
    kf = STATE / "keys.enc"
    keys = pc.decrypt_json(MK, "portal-keys", kf.read_bytes()).get("advisors", {}) if kf.exists() else {}
    for uid, name in names.items():
        rot = "all" in rotate or uid in rotate or (name and name in rotate)
        if uid not in keys or rot:
            keys[uid] = {"uid": uid, "pid": secrets.token_hex(6), "key": b64(secrets.token_bytes(32))}
            print("کلید جدید:", name or uid)
        keys[uid]["name"] = name
    keys = {u: e for u, e in keys.items() if u in names}  # معرف حذف‌شده ← کلید و داده‌اش هم حذف

    for uid, e in keys.items():
        key = base64.urlsafe_b64decode(e["key"] + "==")
        try:
            obj = pc.decrypt_json(MK, pc.purpose_for_advisor(uid), src.get(pc.advisor_file_name(MK, uid)))
        except requests.HTTPError:
            print(f"⚠️ فایل معرف «{e['name']}» در مخزن نیست؛ رد شد.")
            continue
        n = 0
        for lst in ("students", "archive"):
            for s in obj.get(lst, []):
                for kind, entries in (s.get("files") or {}).items():
                    for f in entries:
                        h = hmac.new(key, f"{s['row']}:{kind}:{f.get('e')}".encode(), hashlib.sha256).hexdigest()[:32]
                        try:
                            write(f"{e['pid']}/f/{h}.bin", seal(key, "file:" + h, download(src, uid, s["row"], kind, f)))
                            f["h"], f["c"] = h, 1
                            n += 1
                        except requests.HTTPError:
                            print(f"⚠️ فایل {kind} ردیف {s['row']} در مخزن نیست؛ رد شد.")
        write(f"{e['pid']}/data.bin", seal(key, "data", json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()))
        print(f"{e['name'] or uid}: {len(obj.get('students', []))} دانشجو، {n} فایل")

    blob = pc.encrypt_json(MK, "portal-keys", {"advisors": keys})
    kf.write_bytes(blob)
    write("keys.enc", blob)
    sf.write_text(json.dumps({"sha": sha}))
    flag(True)
    return 0


MK = ""
if __name__ == "__main__":
    raise SystemExit(main())
