-- ScamShield-AI (Cuong-VnC/phishing-ai-detector) — tra cứu theo TÊN MIỀN
-- Chạy trong: Supabase Dashboard → SQL Editor → New query → dán toàn bộ file → Run.
-- Chạy 1 lần duy nhất. An toàn chạy lại nhiều lần (IF NOT EXISTS / WHERE domain IS NULL).
--
-- Vì sao cần file này:
-- - Code backend tra cứu theo tên miền (không khớp path): vd trong bảng có
--   http://smithsonsmiles.com/wp-includes/js/jcrop/aol/ thì người dùng nhập
--   http://smithsonsmiles.com/ vẫn phải trả kết quả từ bảng đó.
-- - So khớp trực tiếp trên cột url không làm được việc này (cần quét toàn bảng
--   và so chuỗi), nên tách riêng cột domain + index trên domain.
-- - Sau khi chạy file này thì KHÔNG cần 2 lệnh CREATE INDEX trên cột url
--   gửi trước đó nữa (tra cứu giờ dùng cột domain).
--
-- 1. Thêm cột domain cho cả 2 bảng
alter table public.phisurl_cleaned add column if not exists domain text;
alter table public.safeurl_cleaned add column if not exists domain text;

-- 2. Đổ dữ liệu: lấy host từ url, bỏ www., chữ thường, bỏ port nếu có.
--    vd: http://smithsonsmiles.com/wp-includes/js/jcrop/aol/ -> smithsonsmiles.com
--    Chạy mất vài phút với ~1,9 triệu dòng (chỉ chạy cho dòng chưa có domain).
update public.phisurl_cleaned
   set domain = lower(regexp_replace(
                  split_part(split_part(split_part(url, '://', 2), '/', 1), ':', 1),
                  '^www\.', ''))
 where domain is null;

update public.safeurl_cleaned
   set domain = lower(regexp_replace(
                  split_part(split_part(split_part(url, '://', 2), '/', 1), ':', 1),
                  '^www\.', ''))
 where domain is null;

-- 3. Index trên domain để tra cứu còn vài chục ms
create index if not exists idx_phisurl_cleaned_domain
    on public.phisurl_cleaned (domain);
create index if not exists idx_safeurl_cleaned_domain
    on public.safeurl_cleaned (domain);

-- 4. Trigger tự điền domain cho dòng mới (khi import thêm URL sau này)
create or replace function public.set_domain_from_url() returns trigger as $$
begin
  new.domain := lower(regexp_replace(
                  split_part(split_part(split_part(new.url, '://', 2), '/', 1), ':', 1),
                  '^www\.', ''));
  return new;
end;
$$ language plpgsql;

drop trigger if exists trg_phisurl_set_domain on public.phisurl_cleaned;
create trigger trg_phisurl_set_domain
  before insert or update of url on public.phisurl_cleaned
  for each row execute function public.set_domain_from_url();

drop trigger if exists trg_safeurl_set_domain on public.safeurl_cleaned;
create trigger trg_safeurl_set_domain
  before insert or update of url on public.safeurl_cleaned
  for each row execute function public.set_domain_from_url();

-- 5. Kiểm tra: 2 dòng dưới phải trả về 0 (mọi dòng đã có domain).
select count(*) as missing_domain_phis
  from public.phisurl_cleaned where domain is null or domain = '';
select count(*) as missing_domain_safe
  from public.safeurl_cleaned where domain is null or domain = '';

-- 6. Kiểm tra mẫu: domain của URL hay test phải là smithsonsmiles.com
select url, domain from public.phisurl_cleaned
 where url like '%smithsonsmiles%' limit 3;
