import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from supabase import create_client, Client
from dotenv import load_dotenv

# --- 1. LOAD CẤU HÌNH BIẾN MÔI TRƯỜNG ---
load_dotenv()

SUPABASE_URL = os.getenv("EXPO_PUBLIC_SUPABASE_URL")
SUPABASE_KEY = os.getenv("EXPO_PUBLIC_SUPABASE_KEY")

# --- 2. TÊN BẢNG THẬT TRONG SUPABASE (đã xác minh 05/12/2026) ---
#   phisurl_cleaned : 767.225 URL phishing (label 0)
#   safeurl_cleaned : 1.123.605 URL an toàn (label 1)
# Cả hai đều có cột url (text) và cột domain (text, xem file
# scamshield-domain-migration.sql — phải chạy 1 lần trong Supabase
# SQL Editor để thêm cột, đổ dữ liệu và tạo index).
TABLE_PHISHING = "phisurl_cleaned"
TABLE_SAFE = "safeurl_cleaned"

# --- 3. KHỞI TẠO KẾT NỐI ---
try:
    if not SUPABASE_URL or not SUPABASE_KEY:
        print("⚠️ CẢNH BÁO: Chưa cấu hình SUPABASE_URL hoặc SUPABASE_KEY trong .env")
        supabase: Client = None
    else:
        supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
        print("✅ Kết nối Database Supabase thành công!")
except Exception as e:
    print(f"❌ Lỗi kết nối Database: {e}")
    supabase = None

# --- 4. CACHE TRA CỨU TRONG BỘ NHỚ (hit + miss) ---
# Khóa cache là tên miền đã chuẩn hóa (không phải URL đầy đủ) nên các
# path khác nhau của cùng một tên miền dùng chung 1 kết quả. TTL 10 phút,
# tối đa 5000 tên miền. Chỉ cache kết quả tra cứu thành công (lỗi mạng
# hoặc cột domain chưa có thì không cache để lần sau thử lại).
_CACHE_TTL = 600
_CACHE_MAX = 5000
_cache = {}
_cache_lock = threading.Lock()


def _cache_get(key):
    """Trả về (True, kết_quả) nếu còn hạn, ngược lại (False, None)."""
    with _cache_lock:
        ent = _cache.get(key)
        if ent is None:
            return False, None
        ts, value = ent
        if time.time() - ts > _CACHE_TTL:
            del _cache[key]
            return False, None
        return True, value


def _cache_set(key, value):
    with _cache_lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.clear()
        _cache[key] = (time.time(), value)


def _normalize_host(url: str) -> str:
    """Trích tên miền (host) từ URL để tra cứu theo tên miền, không khớp path.
    Bỏ scheme, port, tiền tố www., chữ thường, bỏ dấu chấm cuối.
    VD: http://smithsonsmiles.com/wp-includes/js/jcrop/aol/
        -> smithsonsmiles.com
    Nhập thiếu scheme (vd: smithsonsmiles.com) vẫn nhận."""
    u = (url or "").strip().lower()
    if not u:
        return ""
    if "://" not in u:
        u = "http://" + u
    host = urlparse(u).hostname or ""
    if host.startswith("www."):
        host = host[4:]
    return host.rstrip(".")


def _query_table(table, host):
    """Trả về row đầu tiên có cùng tên miền, hoặc None.
    Chỉ lấy cột cần thiết (url, label) và dừng ở 1 kết quả.
    Cần index trên cột domain (xem file migration) để tra cứu nhanh
    với ~1 triệu dòng/bảng; nếu cột domain chưa có thì PostgREST báo
    lỗi và hàm gọi sẽ trả None (rơi xuống các tầng sau)."""
    res = (
        supabase.table(table)
        .select("url,label")
        .eq("domain", host)
        .limit(1)
        .execute()
    )
    if res.data:
        return res.data[0]
    return None


# --- 5. CÁC HÀM TRA CỨU DANH SÁCH ---

def check_url_in_db(url: str):
    """
    Kiểm tra TÊN MIỀN của URL có nằm trong danh sách Phishing hoặc Safe
    đã có sẵn không (khớp tên miền, không khớp path).
    VD: trong bảng có http://smithsonsmiles.com/wp-includes/js/jcrop/aol/
    thì người dùng nhập http://smithsonsmiles.com/ vẫn trả về kết quả
    từ bảng đó.
    Trả về dữ liệu nếu tìm thấy, ngược lại trả về None.
    Hai bảng được tra SONG SONG (2 thread) nên thời gian chờ chỉ bằng
    bảng chậm nhất thay vì cộng dồn như tra tuần tự.
    """
    if not supabase:
        return None

    host = _normalize_host(url)
    if not host:
        return None

    cached, value = _cache_get(host)
    if cached:
        return value

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_phis = pool.submit(_query_table, TABLE_PHISHING, host)
            fut_safe = pool.submit(_query_table, TABLE_SAFE, host)
            row_phis = fut_phis.result()
            row_safe = fut_safe.result()

        if row_phis:
            result = {**row_phis, "source": "database_blacklist"}
        elif row_safe:
            result = {**row_safe, "source": "database_whitelist"}
        else:
            result = None
    except Exception as e:
        print(f"⚠️ Lỗi khi tra cứu Database: {e}")
        return None

    _cache_set(host, result)
    return result


# --- SQL MIGRATION (chạy 1 lần trong Supabase Dashboard -> SQL Editor) ---
# Xem file scamshield-domain-migration.sql ở gốc repo: thêm cột domain
# cho cả 2 bảng, đổ dữ liệu từ cột url, tạo index trên domain và trigger
# tự điền domain cho dòng mới. Không chạy file này thì tra cứu theo tên
# miền chưa chạy được (cột domain chưa có).
