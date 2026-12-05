import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from supabase import create_client, Client
from dotenv import load_dotenv

# --- 1. LOAD CẤU HÌNH BIẾN MÔI TRƯỜNG ---
load_dotenv()

SUPABASE_URL = os.getenv("EXPO_PUBLIC_SUPABASE_URL")
SUPABASE_KEY = os.getenv("EXPO_PUBLIC_SUPABASE_KEY")

# --- 2. TÊN BẢNG THẬT TRONG SUPABASE (đã xác minh 05/12/2026) ---
# Tên cũ phishing_urls / safe_urls KHÔNG tồn tại trong project này nên
# PostgREST trả 404 PGRST205 -> tra cứu DB luôn trả None. Bảng thật:
#   phisurl_cleaned : 767.225 URL phishing (label 0)
#   safeurl_cleaned : 1.123.605 URL an toàn (label 1)
# Cả hai đều có cột url (text). Cần index trên cột url để tra cứu nhanh
# (xem SQL cuối file) vì mỗi bảng ~1 triệu dòng.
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
# Tra cứu lặp lại cùng URL trả ngay không cần gọi Supabase. TTL 10 phút,
# tối đa 5000 URL để bộ nhớ không phình. Chỉ cache kết quả tra cứu thành
# công (lỗi mạng không cache để lần sau thử lại).
_CACHE_TTL = 600
_CACHE_MAX = 5000
_cache = {}
_cache_lock = threading.Lock()


def _cache_get(url):
    """Trả về (True, kết_quả) nếu còn hạn, ngược lại (False, None)."""
    with _cache_lock:
        ent = _cache.get(url)
        if ent is None:
            return False, None
        ts, value = ent
        if time.time() - ts > _CACHE_TTL:
            del _cache[url]
            return False, None
        return True, value


def _cache_set(url, value):
    with _cache_lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.clear()
        _cache[url] = (time.time(), value)


def _query_table(table, clean_url):
    """Trả về row đầu tiên khớp url, hoặc None.
    Chỉ lấy cột cần thiết (url, label) và dừng ở 1 kết quả."""
    res = (
        supabase.table(table)
        .select("url,label")
        .eq("url", clean_url)
        .limit(1)
        .execute()
    )
    if res.data:
        return res.data[0]
    return None


# --- 5. CÁC HÀM TRA CỨU DANH SÁCH ---

def check_url_in_db(url: str):
    """
    Kiểm tra URL có nằm trong danh sách Phishing hoặc Safe đã có sẵn không.
    Trả về dữ liệu nếu tìm thấy, ngược lại trả về None.
    Hai bảng được tra SONG SONG (2 thread) nên thời gian chờ chỉ bằng
    bảng chậm nhất thay vì cộng dồn như tra tuần tự.
    """
    if not supabase:
        return None

    clean_url = url.strip().lower()

    cached, value = _cache_get(clean_url)
    if cached:
        return value

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_phis = pool.submit(_query_table, TABLE_PHISHING, clean_url)
            fut_safe = pool.submit(_query_table, TABLE_SAFE, clean_url)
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

    _cache_set(clean_url, result)
    return result


# --- SQL TẠO INDEX (chạy 1 lần trong Supabase Dashboard -> SQL Editor) ---
# Tra cứu khớp chính xác trên cột url với ~1 triệu dòng/bảng sẽ quét toàn
# bảng nếu không có index. Chạy 2 lệnh sau để tra cứu còn vài chục ms:
#
#   CREATE INDEX IF NOT EXISTS idx_phisurl_cleaned_url
#       ON public.phisurl_cleaned (url);
#   CREATE INDEX IF NOT EXISTS idx_safeurl_cleaned_url
#       ON public.safeurl_cleaned (url);
