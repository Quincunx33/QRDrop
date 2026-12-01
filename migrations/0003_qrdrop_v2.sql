-- QRDrop V2 Share API extensions: chunked upload tracking, protocol versioning,
-- durable Postgres rate-limiting, and log sweep indexes.

alter table shares
  add column if not exists protocol_version integer not null default 1,
  add column if not exists upload_status text not null default 'complete',
  add column if not exists total_assets integer not null default 0,
  add column if not exists manifest_json text;

do $$
begin
  if not exists (
    select 1 from pg_constraint where conname = 'shares_upload_status_chk'
  ) then
    alter table shares
      add constraint shares_upload_status_chk
      check (upload_status in ('uploading', 'complete', 'failed'));
  end if;
end $$;

create index if not exists shares_upload_status_idx on shares (upload_status, created_at);
create index if not exists share_access_logs_accessed_at_idx on share_access_logs (accessed_at);

create table if not exists share_rate_limits (
  bucket_key text primary key,
  window_start timestamptz not null,
  window_end timestamptz not null,
  hit_count integer not null default 1
);

create index if not exists share_rate_limits_window_end_idx on share_rate_limits (window_end);
