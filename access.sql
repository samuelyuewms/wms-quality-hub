-- Dedicated Supabase project only. Existing buckets must be reviewed separately.
begin;
create schema if not exists wms_internal;
revoke all on schema wms_internal from public,anon,authenticated;
create table wms_internal.staff (
  user_id uuid primary key references auth.users(id) on delete cascade,
  approved_email text unique not null,
  access_level text not null check(access_level in ('administrator','reviewer')),
  enabled boolean not null default true
);
alter table wms_internal.staff enable row level security;
revoke all on wms_internal.staff from public,anon,authenticated;
create function wms_internal.can_read() returns boolean language sql stable security definer
set search_path = '' as $$
 select exists (
   select 1 from wms_internal.staff s join auth.users u on u.id=s.user_id
   where s.user_id=auth.uid() and s.enabled and u.email_confirmed_at is not null
   and lower(u.email)=lower(s.approved_email)
   and lower(auth.jwt()->>'email')=lower(s.approved_email)
   and not coalesce(u.is_anonymous,false)
 );
$$;
revoke all on function wms_internal.can_read() from public,anon;
grant usage on schema wms_internal to authenticated;
grant execute on function wms_internal.can_read() to authenticated;
insert into storage.buckets(id,name,public,allowed_mime_types)
values ('wms-quality','wms-quality',false,array['application/json','application/pdf']);
create policy wms_registered_read on storage.objects for select to authenticated
using (bucket_id='wms-quality' and (name='register.json' or name ~ '^pdf/[0-9]+[.]pdf$')
 and (select wms_internal.can_read()));
commit;
