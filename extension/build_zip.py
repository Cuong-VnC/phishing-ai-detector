#!/usr/bin/env python3
"""Đóng gói extension ScamShield-AI thành file zip để tải từ website.

Chạy từ thư mục gốc của repo (hoặc bất kỳ đâu — script tự tìm thư mục của nó):

    python3 extension/build_zip.py

Kết quả: frontend/scamshield-extension.zip — file này được commit để Vercel
phục vụ ở nút "Tải extension" trên website. Build lại zip sau mỗi lần sửa
extension rồi commit cả code lẫn zip.

Zip chỉ chứa các file extension cần thiết (manifest, js, html, css, icons,
README). build_zip.py KHÔNG tự đưa chính nó vào zip.
"""

import sys
import zipfile
from pathlib import Path

EXT_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXT_DIR.parent
OUT = REPO_ROOT / "frontend" / "scamshield-extension.zip"

# File/thư mục được đưa vào zip (đường dẫn tương đối trong extension/).
INCLUDE = [
    "manifest.json",
    "config.js",
    "background.js",
    "popup.html",
    "popup.js",
    "popup.css",
    "content.js",
    "README.md",
    "icons/icon16.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
]


def main() -> int:
    missing = [f for f in INCLUDE if not (EXT_DIR / f).is_file()]
    if missing:
        print("Thiếu file extension:", ", ".join(missing), file=sys.stderr)
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in INCLUDE:
            zf.write(EXT_DIR / rel, arcname=rel)
    size = OUT.stat().st_size
    print(f"Đã tạo {OUT.relative_to(REPO_ROOT)} ({size:,} byte, {len(INCLUDE)} file)")
    with zipfile.ZipFile(OUT) as zf:
        for info in zf.infolist():
            print(f"  {info.filename} ({info.file_size:,} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
