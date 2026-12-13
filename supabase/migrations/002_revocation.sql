-- Phase 5: revocation and income slip refresh (§7.1a, §7.6).
-- Paste into the Supabase SQL editor once. Safe to re-run.

-- Which worker a slip belongs to: the bank's pseudonymous record id (e.g. 'ravi'), never a
-- name. /api/revoke and /api/income/refresh only act on the logged-in worker's slips.
alter table slips add column if not exists worker_ref text;
alter table slips add column if not exists revoked_at timestamptz;
-- Income slips only: last month covered ('YYYY-MM'). A period label like expires_at, never
-- an amount or band; lets the bank refuse an older income slip while a later one is live.
alter table slips add column if not exists covers_through text;
create index if not exists slips_worker_ref_type_idx on slips (worker_ref, type, issued_at desc);

-- Set status index p_index of list p_list to 1 (revoked), atomically, in one UPDATE.
-- The list is MSB-first per byte (W3C Bitstring Status List) but Postgres set_bit()
-- numbers bits LSB-first within each byte, so index i is set_bit position
-- (i / 8) * 8 + (7 - i % 8). Mirrored by pgBitPosition() in src/lib/status-list/publish.ts.
create or replace function revoke_status_index(p_list text, p_index integer)
returns void
language plpgsql
set search_path = public
as $$
declare
  n integer;
begin
  if p_index is null or p_index < 0 then
    raise exception 'status index must be >= 0';
  end if;
  update status_lists
     set bits = set_bit(bits, (p_index / 8) * 8 + (7 - p_index % 8), 1),
         updated_at = now()
   where id = p_list
     and p_index < length(bits) * 8;
  get diagnostics n = row_count;
  if n <> 1 then
    raise exception 'status list % has no index %', p_list, p_index;
  end if;
end;
$$;

-- Revoke one slip: flip its bit, stamp revoked_at (first time only) and optionally record
-- the slip that supersedes it (monthly income refresh). All in one transaction.
-- Returns 'revoked' or 'not_found'. With a successor given, nothing changes and it returns
-- 'already_superseded' (two racing refreshes cannot both win) or 'already_revoked' (the
-- slip was revoked meanwhile, e.g. via /api/revoke: a refresh must not outlive that).
create or replace function revoke_slip(p_slip_id text, p_superseded_by text default null)
returns text
language plpgsql
set search_path = public
as $$
declare
  r record;
begin
  select status_list, status_index, superseded_by, revoked_at
    into r
    from slips
   where id = p_slip_id
     for update;
  if not found then
    return 'not_found';
  end if;
  if p_superseded_by is not null and r.superseded_by is not null then
    return 'already_superseded';
  end if;
  if p_superseded_by is not null and r.revoked_at is not null then
    return 'already_revoked';
  end if;
  perform revoke_status_index(r.status_list, r.status_index);
  update slips
     set revoked_at = coalesce(revoked_at, now()),
         superseded_by = coalesce(p_superseded_by, superseded_by)
   where id = p_slip_id;
  return 'revoked';
end;
$$;

-- A new income slip was issued to p_worker: revoke every other live income slip of that
-- worker issued no later than it, with superseded_by = p_new_id (one income slip per bank:
-- only the latest verifies). Rows are locked, so concurrent issuances serialise; no row cap.
-- Returns the status list ids that changed.
create or replace function supersede_income(p_worker text, p_new_id text)
returns text[]
language plpgsql
set search_path = public
as $$
declare
  v_issued timestamptz;
  r record;
  lists text[] := '{}';
begin
  select issued_at into v_issued
    from slips
   where id = p_new_id and worker_ref = p_worker and type = 'IncomeRecordFY';
  if not found then
    raise exception 'income slip % not found for this worker', p_new_id;
  end if;
  for r in
    select id, status_list, status_index
      from slips
     where worker_ref = p_worker
       and type = 'IncomeRecordFY'
       and id <> p_new_id
       and revoked_at is null
       and superseded_by is null
       and issued_at <= v_issued
     order by id
       for update
  loop
    perform revoke_status_index(r.status_list, r.status_index);
    update slips set revoked_at = now(), superseded_by = p_new_id where id = r.id;
    if not (r.status_list = any(lists)) then
      lists := lists || r.status_list;
    end if;
  end loop;
  return lists;
end;
$$;

-- Only the server (service role) may call these; the browser's anon key cannot.
revoke all on function revoke_status_index(text, integer) from public, anon, authenticated;
revoke all on function revoke_slip(text, text) from public, anon, authenticated;
revoke all on function supersede_income(text, text) from public, anon, authenticated;
grant execute on function revoke_status_index(text, integer) to service_role;
grant execute on function revoke_slip(text, text) to service_role;
grant execute on function supersede_income(text, text) to service_role;
