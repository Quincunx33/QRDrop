-- MySQL 8 schema for a self-hosted QRDrop API.
-- This file is not applied by the hosted app. The running app uses Postgres
-- (Neon when deployed, embedded Postgres in the preview). Do not point the
-- hosted app at this script and expect it to run.

create table if not exists shares (
  id bigint not null auto_increment,
  token_hash char(64) not null,
  qr_type varchar(16) not null,
  file_name varchar(128) not null,
  file_size bigint not null,
  qr_count int not null,
  protocol_version int not null default 1,
  upload_status varchar(16) not null default 'complete',
  total_assets int not null default 0,
  manifest_json mediumtext null,
  created_at datetime(6) not null,
  expires_at datetime(6) not null,
  status varchar(16) not null default 'active',
  primary key (id),
  unique key shares_token_hash (token_hash),
  key shares_expires_at_idx (expires_at),
  key shares_status_idx (status),
  key shares_upload_status_idx (upload_status, created_at),
  constraint shares_status_chk check (status in ('active', 'expired')),
  constraint shares_upload_status_chk check (upload_status in ('uploading', 'complete', 'failed')),
  constraint shares_qr_type_chk check (qr_type in ('single', 'multi'))
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_bin;

create table if not exists qr_assets (
  id bigint not null auto_increment,
  share_id bigint not null,
  asset_path varchar(255) not null,
  sequence_number int not null,
  checksum char(64) not null,
  content longblob not null,
  primary key (id),
  unique key qr_assets_share_seq (share_id, sequence_number),
  key qr_assets_share_id_idx (share_id),
  constraint qr_assets_share_fk foreign key (share_id) references shares (id) on delete cascade
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_bin;

create table if not exists share_access_logs (
  id bigint not null auto_increment,
  share_id bigint not null,
  accessed_at datetime(6) not null,
  access_status varchar(16) not null,
  primary key (id),
  key share_access_logs_share_id_idx (share_id),
  key share_access_logs_accessed_at_idx (accessed_at),
  constraint share_access_logs_share_fk foreign key (share_id) references shares (id) on delete cascade
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_bin;

create table if not exists share_rate_limits (
  bucket_key varchar(128) not null,
  window_start datetime(6) not null,
  window_end datetime(6) not null,
  hit_count int not null default 1,
  primary key (bucket_key),
  key share_rate_limits_window_end_idx (window_end)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_bin;
