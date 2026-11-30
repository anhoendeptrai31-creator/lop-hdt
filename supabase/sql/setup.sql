-- HDT PHÊRÔ – TRUNG THÀNH
-- Chạy trong Supabase SQL Editor sau khi sao lưu/kiểm tra schema hiện có.
-- Không chứa service_role key hoặc bất kỳ khóa bí mật nào.

create table if not exists public.hdt_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  full_name text not null,
  role text not null check (role in ('bcs','kll','member')),
  member_id bigint null,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.hdt_records (
  category text not null,
  id bigint not null,
  member_id bigint null,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  primary key (category, id)
);

create index if not exists hdt_records_category_idx on public.hdt_records(category);
create index if not exists hdt_records_member_idx on public.hdt_records(member_id);

alter table public.hdt_profiles enable row level security;
alter table public.hdt_records enable row level security;

create or replace function public.hdt_current_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select p.role
  from public.hdt_profiles p
  where p.user_id = auth.uid() and p.is_active = true
  limit 1;
$$;

create or replace function public.hdt_current_member_id()
returns bigint
language sql
stable
security definer
set search_path = public
as $$
  select p.member_id
  from public.hdt_profiles p
  where p.user_id = auth.uid() and p.is_active = true
  limit 1;
$$;

revoke all on function public.hdt_current_role() from public;
revoke all on function public.hdt_current_member_id() from public;
grant execute on function public.hdt_current_role() to authenticated;
grant execute on function public.hdt_current_member_id() to authenticated;

-- Xóa các policy cùng tên để có thể chạy lại script.
drop policy if exists hdt_profiles_select_self_or_bcs on public.hdt_profiles;
drop policy if exists hdt_records_select_by_role on public.hdt_records;
drop policy if exists hdt_records_insert_by_role on public.hdt_records;
drop policy if exists hdt_records_update_by_role on public.hdt_records;
drop policy if exists hdt_records_delete_by_role on public.hdt_records;

create policy hdt_profiles_select_self_or_bcs
on public.hdt_profiles for select to authenticated
using (user_id = auth.uid() or public.hdt_current_role() = 'bcs');

create policy hdt_records_select_by_role
on public.hdt_records for select to authenticated
using (
  public.hdt_current_role() = 'bcs'
  or (
    public.hdt_current_role() = 'kll'
    and category in ('members','scores','attendance')
  )
  or (
    public.hdt_current_role() = 'member'
    and (
      (category = 'members' and id = public.hdt_current_member_id())
      or (category in ('scores','attendance') and member_id = public.hdt_current_member_id())
    )
  )
);

create policy hdt_records_insert_by_role
on public.hdt_records for insert to authenticated
with check (
  public.hdt_current_role() = 'bcs'
  or (public.hdt_current_role() = 'kll' and category in ('scores','attendance'))
);

create policy hdt_records_update_by_role
on public.hdt_records for update to authenticated
using (
  public.hdt_current_role() = 'bcs'
  or (public.hdt_current_role() = 'kll' and category in ('scores','attendance'))
)
with check (
  public.hdt_current_role() = 'bcs'
  or (public.hdt_current_role() = 'kll' and category in ('scores','attendance'))
);

create policy hdt_records_delete_by_role
on public.hdt_records for delete to authenticated
using (
  public.hdt_current_role() = 'bcs'
  or (public.hdt_current_role() = 'kll' and category in ('scores','attendance'))
);

grant select on public.hdt_profiles to authenticated;
grant select, insert, update, delete on public.hdt_records to authenticated;

-- Sau khi tạo user Ban cán sự và Ban kỉ luật trong Authentication > Users,
-- thay hai UUID bên dưới bằng User UID tương ứng rồi chạy phần INSERT.
-- Không tạo mật khẩu tại đây; mật khẩu được đặt trong Supabase Auth.
--
-- insert into public.hdt_profiles(user_id, username, full_name, role, member_id, is_active)
-- values
--   ('THAY-UUID-BAN-CAN-SU'::uuid, 'bancansu', 'Ban cán sự', 'bcs', null, true),
--   ('THAY-UUID-BAN-KI-LUAT'::uuid, 'bankyluat', 'Ban kỉ luật', 'kll', null, true)
-- on conflict (user_id) do update set
--   username = excluded.username,
--   full_name = excluded.full_name,
--   role = excluded.role,
--   member_id = excluded.member_id,
--   is_active = excluded.is_active;
