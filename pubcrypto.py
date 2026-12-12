"""توابع رمزنگاری مشترک بین برنامه‌ی دسکتاپ (publish.py) و ربات (referrer_bot/bot.py).

این فایل باید در هر دو جا یکسان باشد (کپی دقیق).

- یک «کلید اصلی» (master key، ۳۲ بایت تصادفی) فقط پیش برنامه و ربات می‌ماند، نه در گیت‌هاب.
- از کلید اصلی با HKDF کلیدهای جدا برای هر کاربرد ساخته می‌شود (حساب‌ها، هر معرف، نام فایل‌ها).
- رمز معرف‌ها با scrypt هش می‌شود (کتابخانه‌ی استاندارد پایتون).
"""

import base64
import hashlib
import hmac
import json
import re
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ACCOUNTS_FILE = "accounts.enc"
DATA_DIR = "data"

_SCRYPT_N_LOG2 = 14
_SCRYPT_R = 8
_SCRYPT_P = 1


class DecryptError(Exception):
    pass


def new_master_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _master_bytes(master_key: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(master_key.strip())
    except Exception as e:
        raise ValueError("کلید اصلی معتبر نیست") from e
    if len(raw) != 32:
        raise ValueError("کلید اصلی باید ۳۲ بایت (base64) باشد")
    return raw


def _derive(master_key: str, info: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode("utf-8")
    ).derive(_master_bytes(master_key))


def _fernet(master_key: str, purpose: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_derive(master_key, "enc:" + purpose)))


def advisor_file_name(master_key: str, uid: str) -> str:
    """نام تصادفی و غیرقابل‌حدس فایل هر معرف (بدون کلید اصلی قابل محاسبه نیست)."""
    key = _derive(master_key, "filename")
    digest = hmac.new(key, uid.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{DATA_DIR}/{digest}.enc"


def file_blob_name(master_key: str, uid: str, row, kind: str, ext: str) -> str:
    """نام تصادفی و غیرقابل‌حدس فایل رمزنگاری‌شده‌ی یک دانشجو (فایل نهایی / عراقی ؛ docx / pdf)."""
    key = _derive(master_key, "filename")
    digest = hmac.new(key, f"file:{uid}:{row}:{kind}:{ext}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{DATA_DIR}/f/{digest}.enc"


def purpose_for_file(uid: str, row, kind: str, ext: str) -> str:
    return f"file:{uid}:{row}:{kind}:{ext}"


# ---- فایل‌های بزرگ به قطعه‌های کوچک تقسیم می‌شوند تا آپلود هر قطعه چند ثانیه طول بکشد
# (اینترنت کند یا ناپایدار و فایل‌های تا ۵۰ مگابایت مشکل نسازند). هر قطعه جدا رمزنگاری می‌شود.
CHUNK_BYTES = 2 * 1024 * 1024  # حجم هر قطعه‌ی خام (قبل از رمزنگاری)


def chunk_count(size: int) -> int:
    """تعداد قطعه‌ها؛ 1 یعنی فایل کامل در یک blob با نام و رمز قدیمی (سازگار با نسخه‌های قبلی)."""
    return max(1, -(-int(size) // CHUNK_BYTES))


def file_chunk_name(master_key: str, uid: str, row, kind: str, ext: str, i: int) -> str:
    """نام تصادفی قطعه‌ی i ام (از 0) یک فایل بزرگ."""
    key = _derive(master_key, "filename")
    digest = hmac.new(
        key, f"file:{uid}:{row}:{kind}:{ext}:part{i}".encode("utf-8"), hashlib.sha256
    ).hexdigest()[:32]
    return f"{DATA_DIR}/f/{digest}.enc"


def purpose_for_chunk(uid: str, row, kind: str, ext: str, i: int, n: int) -> str:
    """تعداد کل قطعه‌ها (n) هم در کلید هست؛ پس قطعه‌های دو نسخه‌ی مختلف هرگز با هم سر هم نمی‌شوند."""
    return f"file:{uid}:{row}:{kind}:{ext}:part:{i}:{n}"


def encrypt_bytes(master_key: str, purpose: str, raw: bytes) -> bytes:
    return _fernet(master_key, purpose).encrypt(raw)


def decrypt_bytes(master_key: str, purpose: str, blob: bytes) -> bytes:
    try:
        return _fernet(master_key, purpose).decrypt(blob)
    except InvalidToken as e:
        raise DecryptError("رمزگشایی ممکن نشد (کلید اشتباه یا فایل خراب)") from e


def accounts_path() -> str:
    return f"{DATA_DIR}/{ACCOUNTS_FILE}"


def encrypt_json(master_key: str, purpose: str, obj) -> bytes:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return _fernet(master_key, purpose).encrypt(raw)


def decrypt_json(master_key: str, purpose: str, blob: bytes):
    try:
        raw = _fernet(master_key, purpose).decrypt(blob)
    except InvalidToken as e:
        raise DecryptError("رمزگشایی ممکن نشد (کلید اشتباه یا فایل خراب)") from e
    return json.loads(raw.decode("utf-8"))


def purpose_for_advisor(uid: str) -> str:
    return "advisor:" + uid


PURPOSE_ACCOUNTS = "accounts"


_DIGIT_MAP = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def normalize_phone(raw: str) -> str:
    """شماره‌ی موبایل را به یک شکل یکتا (فقط رقم، همراه کد کشور) درمی‌آورد؛ نامعتبر → رشته‌ی خالی.

    09123456789 ، +98 912 345 6789 ، 00989123456789 ، 989123456789 ← همه 989123456789
    شماره‌ی تلگرام (contact.phone_number) و شماره‌ای که مدیر تایپ می‌کند با همین تابع مقایسه می‌شوند."""
    s = re.sub(r"\D", "", (raw or "").translate(_DIGIT_MAP))
    if s.startswith("00"):
        s = s[2:]
    if s.startswith("0") and len(s) == 11:  # 09xxxxxxxxx
        s = "98" + s[1:]
    elif s.startswith("9") and len(s) == 10:  # 9xxxxxxxxx
        s = "98" + s
    return s if 10 <= len(s) <= 15 else ""


MAX_PHONES = 5


def parse_phones(raw) -> tuple:
    """چند شماره را (با ویرگول، «،»، «؛»، ; ، / ، | یا خط جدید جدا شده؛ یا یک لیست) می‌گیرد.
    برمی‌گرداند: (شماره‌های معتبرِ نرمال‌شده‌ی یکتا به‌ترتیب ورود، تکه‌های نامعتبر).
    فاصله جداکننده نیست (+98 912 345 6789 یک شماره است)."""
    parts = list(raw) if isinstance(raw, (list, tuple, set)) else re.split(r"[,،;؛/|\n\r]+", raw or "")
    good, bad = [], []
    for part in parts:
        part = (part or "").strip()
        if not part:
            continue
        n = normalize_phone(part)
        if not n:
            bad.append(part)
        elif n not in good:
            good.append(n)
    return good, bad


def split_phones(raw) -> list:
    """فقط شماره‌های معتبر (برای خواندن مقدار ذخیره‌شده/منتشرشده)."""
    return parse_phones(raw)[0]


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=1 << _SCRYPT_N_LOG2, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32
    )
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N_LOG2, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_log2, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=1 << int(n_log2), r=int(r), p=int(p), dklen=len(expected)
        )
    except Exception:
        return False
    return hmac.compare_digest(dk, expected)


# یک هش ساختگی؛ برای اینکه زمان پاسخ با نام‌کاربری ناموجود هم یکسان باشد
DUMMY_HASH = hash_password("dummy-password-for-timing")


def fingerprint(stored_hash: str) -> str:
    """اثر انگشت کوتاه هش رمز؛ با عوض‌شدن رمز، نشست‌های قبلی ربات باطل می‌شوند."""
    return hashlib.sha256(stored_hash.encode("utf-8")).hexdigest()[:16]
