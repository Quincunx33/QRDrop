-- QRDrop temporary QR shares. Rows are unowned (no accounts).
-- Asset bytes live in qr_assets.content because serverless disks are not durable.
-- asset_path is a logical key, never a client-supplied filesystem path.

create table if not exists shares (
  id bigserial primary key,
  token_hash text not null unique,
  qr_type text not null,
  file_name text not null,
  file_size bigint not null,
  qr_count integer not null,
  created_at timestamptz not null,
  expires_at timestamptz not null,
  status text not null default 'active',
  constraint shares_status_chk check (status in ('active', 'expired')),
  constraint shares_qr_type_chk check (qr_type in ('single', 'multi'))
);

create index if not exists shares_expires_at_idx on shares (expires_at);
create index if not exists shares_status_idx on shares (status);

create table if not exists qr_assets (
  id bigserial primary key,
  share_id bigint not null references shares (id) on delete cascade,
  asset_path text not null,
  sequence_number integer not null,
  checksum text not null,
  content bytea not null,
  unique (share_id, sequence_number)
);

create index if not exists qr_assets_share_id_idx on qr_assets (share_id);

create table if not exists share_access_logs (
  id bigserial primary key,
  share_id bigint not null references shares (id) on delete cascade,
  accessed_at timestamptz not null,
  access_status text not null
);

create index if not exists share_access_logs_share_id_idx on share_access_logs (share_id);
