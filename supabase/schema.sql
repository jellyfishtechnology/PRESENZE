-- =====================================================================
-- Presenze — schema del database (Supabase / Postgres)
-- Solo nomi di battesimo, nessun dato personale sensibile.
-- I dipendenti NON hanno accesso diretto alle tabelle: usano solo le
-- funzioni employee_* qui sotto. Gli amministratori leggono le tabelle
-- (protette da RLS) e modificano tramite funzioni admin_* che lasciano
-- traccia nello storico modifiche.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- Tabelle
-- ---------------------------------------------------------------------
create table if not exists public.employees (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(btrim(name)) between 1 and 40),
  pin_hash    text not null,
  active      boolean not null default true,
  created_at  timestamptz not null default now()
);

create table if not exists public.devices (
  id            uuid primary key default gen_random_uuid(),
  employee_id   uuid not null references public.employees(id) on delete cascade,
  token_hash    text not null unique,
  label         text,
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  revoked_at    timestamptz
);

create table if not exists public.punches (
  id               bigint generated always as identity primary key,
  employee_id      uuid not null references public.employees(id) on delete restrict,
  kind             text not null check (kind in ('entrata','inizio_pausa','fine_pausa','uscita')),
  punched_at       timestamptz not null default now(),
  lat              double precision check (lat between -90 and 90),
  lng              double precision check (lng between -180 and 180),
  accuracy_m       double precision check (accuracy_m >= 0),
  location_status  text not null default 'disattivata'
                   check (location_status in ('ok','negata','non_disponibile','disattivata')),
  device_id        uuid references public.devices(id) on delete set null,
  source           text not null default 'app' check (source in ('app','admin')),
  note             text check (char_length(note) <= 300),
  deleted_at       timestamptz,
  created_at       timestamptz not null default now()
);
create index if not exists punches_emp_time on public.punches (employee_id, punched_at desc);
create index if not exists punches_time on public.punches (punched_at);
create index if not exists punches_device on public.punches (device_id);
create index if not exists devices_employee on public.devices (employee_id);

create table if not exists public.punch_audit (
  id           bigint generated always as identity primary key,
  punch_id     bigint,
  action       text not null,
  old_data     jsonb,
  new_data     jsonb,
  admin_email  text,
  at           timestamptz not null default now()
);

create table if not exists public.admins (
  user_id  uuid primary key references auth.users(id) on delete cascade,
  email    text
);

create table if not exists public.settings (
  id                   int primary key default 1 check (id = 1),
  geolocation_enabled  boolean not null default false,
  updated_at           timestamptz not null default now()
);
insert into public.settings (id) values (1) on conflict do nothing;

create table if not exists public.login_attempts (
  id       bigint generated always as identity primary key,
  ip       text,
  success  boolean not null,
  at       timestamptz not null default now()
);
create index if not exists login_attempts_ip_at on public.login_attempts (ip, at);

create table if not exists public.backup_tokens (
  token_hash  text primary key,
  created_at  timestamptz not null default now()
);

-- ---------------------------------------------------------------------
-- Permessi sulle tabelle: niente per gli anonimi, sola lettura per gli
-- amministratori (filtrata da RLS). Il PIN cifrato e i token dei
-- dispositivi non sono mai leggibili dal pannello.
-- ---------------------------------------------------------------------
alter table public.employees      enable row level security;
alter table public.devices        enable row level security;
alter table public.punches        enable row level security;
alter table public.punch_audit    enable row level security;
alter table public.admins         enable row level security;
alter table public.settings       enable row level security;
alter table public.login_attempts enable row level security;
alter table public.backup_tokens  enable row level security;

revoke all on public.employees, public.devices, public.punches, public.punch_audit,
              public.admins, public.settings, public.login_attempts, public.backup_tokens
  from anon, authenticated;

grant select (id, name, active, created_at) on public.employees to authenticated;
grant select (id, employee_id, label, created_at, last_seen_at, revoked_at) on public.devices to authenticated;
grant select on public.punches, public.punch_audit, public.admins, public.settings to authenticated;

create or replace function public.is_admin()
returns boolean language sql stable security definer
set search_path = public
as $$ select exists (select 1 from public.admins where user_id = auth.uid()) $$;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

drop policy if exists admin_read on public.employees;
create policy admin_read on public.employees   for select to authenticated using ((select public.is_admin()));
drop policy if exists admin_read on public.devices;
create policy admin_read on public.devices     for select to authenticated using ((select public.is_admin()));
drop policy if exists admin_read on public.punches;
create policy admin_read on public.punches     for select to authenticated using ((select public.is_admin()));
drop policy if exists admin_read on public.punch_audit;
create policy admin_read on public.punch_audit for select to authenticated using ((select public.is_admin()));
drop policy if exists admin_read on public.admins;
create policy admin_read on public.admins      for select to authenticated using ((select public.is_admin()));
drop policy if exists admin_read on public.settings;
create policy admin_read on public.settings    for select to authenticated using ((select public.is_admin()));

-- ---------------------------------------------------------------------
-- Funzioni interne
-- ---------------------------------------------------------------------
create or replace function public._sha256(p text)
returns text language sql immutable
set search_path = public, extensions
as $$ select encode(digest(p, 'sha256'), 'hex') $$;

create or replace function public._client_ip()
returns text language sql stable
set search_path = public
as $$
  select coalesce(
    btrim(split_part(
      coalesce(nullif(current_setting('request.headers', true), ''), '{}')::json->>'x-forwarded-for',
      ',', 1)),
    'sconosciuto')
$$;

create or replace function public._random_pin()
returns text language sql volatile
set search_path = public, extensions
as $$
  select lpad(((('x' || encode(gen_random_bytes(4), 'hex'))::bit(32)::bigint) % 1000000)::text, 6, '0')
$$;

-- Trova il dipendente attivo che ha quel PIN (confronto sul PIN cifrato).
create or replace function public._employee_by_pin(p_pin text)
returns uuid language plpgsql stable
set search_path = public, extensions
as $$
declare r record;
begin
  for r in select id, pin_hash from public.employees where active loop
    if r.pin_hash = crypt(p_pin, r.pin_hash) then return r.id; end if;
  end loop;
  return null;
end $$;

-- Un PIN nuovo e diverso da quelli dei dipendenti attivi.
create or replace function public._unique_pin()
returns text language plpgsql volatile
set search_path = public, extensions
as $$
declare p text; i int := 0;
begin
  loop
    p := public._random_pin();
    exit when public._employee_by_pin(p) is null;
    i := i + 1;
    if i > 50 then raise exception 'impossibile generare un PIN'; end if;
  end loop;
  return p;
end $$;

-- Stato attuale del dipendente in base all'ultima timbratura valida.
-- Se l'ultima timbratura risale a più di 16 ore fa, si considera "fuori"
-- (es. uscita dimenticata: la correggerà l'amministratore).
create or replace function public._employee_state(p_emp uuid)
returns text language sql stable
set search_path = public
as $$
  select case
    when p.kind is null then 'fuori'
    when p.kind = 'uscita' then 'fuori'
    when p.punched_at < now() - interval '16 hours' then 'fuori'
    when p.kind = 'inizio_pausa' then 'in_pausa'
    else 'in_servizio'
  end
  from (select 1) x
  left join lateral (
    select kind, punched_at from public.punches
    where employee_id = p_emp and deleted_at is null
    order by punched_at desc, id desc limit 1
  ) p on true
$$;

-- Dispositivo valido -> dipendente. Errore se il token non è valido.
create or replace function public._device_auth(p_token text, out employee_id uuid, out device_id uuid)
language plpgsql volatile
set search_path = public
as $$
begin
  select d.employee_id, d.id into employee_id, device_id
  from public.devices d join public.employees e on e.id = d.employee_id
  where d.token_hash = public._sha256(coalesce(p_token, '')) and d.revoked_at is null and e.active;
  if device_id is null then raise exception 'dispositivo_non_valido'; end if;
  update public.devices set last_seen_at = now() where id = device_id;
end $$;

create or replace function public._require_admin()
returns text language plpgsql stable
set search_path = public
as $$
begin
  if not public.is_admin() then raise exception 'non_autorizzato'; end if;
  return coalesce(auth.jwt()->>'email', auth.uid()::text);
end $$;

-- ---------------------------------------------------------------------
-- Funzioni per i dipendenti (chiamate dall'app senza login)
-- ---------------------------------------------------------------------
create or replace function public.employee_login(p_pin text, p_label text default null)
returns json language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare
  v_ip text := public._client_ip();
  v_emp uuid;
  v_token text;
  v_name text;
begin
  delete from public.login_attempts where at < now() - interval '1 day';

  -- Nota: gli errori di PIN vengono RESTITUITI e non sollevati, altrimenti
  -- il tentativo fallito verrebbe annullato e il limite non funzionerebbe.
  if (select count(*) from public.login_attempts
      where ip = v_ip and not success and at > now() - interval '15 minutes') >= 8
     or (select count(*) from public.login_attempts
      where not success and at > now() - interval '10 minutes') >= 60 then
    return json_build_object('error', 'troppi_tentativi');
  end if;

  if p_pin is not null and p_pin ~ '^[0-9]{6}$' then
    v_emp := public._employee_by_pin(p_pin);
  end if;
  insert into public.login_attempts (ip, success) values (v_ip, v_emp is not null);
  if v_emp is null then return json_build_object('error', 'pin_errato'); end if;

  v_token := encode(gen_random_bytes(32), 'hex');
  insert into public.devices (employee_id, token_hash, label)
  values (v_emp, public._sha256(v_token), left(p_label, 120));

  select name into v_name from public.employees where id = v_emp;
  return json_build_object('token', v_token, 'name', v_name);
end $$;

create or replace function public.employee_status(p_token text)
returns json language plpgsql volatile security definer
set search_path = public
as $$
declare a record;
begin
  select * into a from public._device_auth(p_token);
  return json_build_object(
    'name',  (select name from public.employees where id = a.employee_id),
    'state', public._employee_state(a.employee_id),
    'geolocation_enabled', (select geolocation_enabled from public.settings where id = 1),
    'server_time', now(),
    'today', coalesce((
      select json_agg(json_build_object('kind', kind, 'at', punched_at) order by punched_at)
      from public.punches
      where employee_id = a.employee_id and deleted_at is null
        and (punched_at at time zone 'Europe/Rome')::date = (now() at time zone 'Europe/Rome')::date
    ), '[]'::json)
  );
end $$;

create or replace function public.employee_punch(
  p_token text, p_kind text,
  p_lat double precision default null, p_lng double precision default null,
  p_accuracy double precision default null, p_location_status text default null)
returns json language plpgsql volatile security definer
set search_path = public
as $$
declare
  a record;
  v_state text;
  v_geo boolean;
  v_status text;
  v_lat double precision; v_lng double precision; v_acc double precision;
begin
  select * into a from public._device_auth(p_token);

  -- un dipendente alla volta: evita doppie timbrature con doppio tocco
  perform pg_advisory_xact_lock(hashtext(a.employee_id::text));

  v_state := public._employee_state(a.employee_id);
  if not (
       (v_state = 'fuori'       and p_kind = 'entrata')
    or (v_state = 'in_servizio' and p_kind in ('inizio_pausa', 'uscita'))
    or (v_state = 'in_pausa'    and p_kind = 'fine_pausa')
  ) then
    raise exception 'timbratura_non_valida';
  end if;

  select geolocation_enabled into v_geo from public.settings where id = 1;
  if not v_geo then
    v_status := 'disattivata';
  elsif p_lat is not null and p_lng is not null
        and p_lat between -90 and 90 and p_lng between -180 and 180 then
    v_status := 'ok'; v_lat := p_lat; v_lng := p_lng;
    v_acc := case when p_accuracy >= 0 then least(p_accuracy, 1000000) end;
  elsif p_location_status = 'negata' then
    v_status := 'negata';
  else
    v_status := 'non_disponibile';
  end if;

  insert into public.punches (employee_id, kind, lat, lng, accuracy_m, location_status, device_id, source)
  values (a.employee_id, p_kind, v_lat, v_lng, v_acc, v_status, a.device_id, 'app');

  return public.employee_status(p_token);
end $$;

create or replace function public.employee_logout(p_token text)
returns void language sql volatile security definer
set search_path = public
as $$
  update public.devices set revoked_at = now()
  where token_hash = public._sha256(coalesce(p_token, '')) and revoked_at is null
$$;

-- ---------------------------------------------------------------------
-- Funzioni per gli amministratori
-- ---------------------------------------------------------------------
create or replace function public.admin_create_employee(p_name text)
returns json language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare v_admin text := public._require_admin(); v_pin text; v_id uuid;
begin
  if p_name is null or char_length(btrim(p_name)) = 0 then raise exception 'nome_mancante'; end if;
  v_pin := public._unique_pin();
  insert into public.employees (name, pin_hash) values (btrim(p_name), crypt(v_pin, gen_salt('bf', 8)))
  returning id into v_id;
  insert into public.punch_audit (action, new_data, admin_email)
  values ('nuovo_dipendente', json_build_object('id', v_id, 'name', btrim(p_name))::jsonb, v_admin);
  return json_build_object('id', v_id, 'name', btrim(p_name), 'pin', v_pin);
end $$;

create or replace function public.admin_reset_pin(p_employee uuid)
returns json language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare v_admin text := public._require_admin(); v_pin text; v_name text;
begin
  v_pin := public._unique_pin();
  update public.employees set pin_hash = crypt(v_pin, gen_salt('bf', 8)) where id = p_employee
  returning name into v_name;
  if v_name is null then raise exception 'dipendente_non_trovato'; end if;
  update public.devices set revoked_at = now() where employee_id = p_employee and revoked_at is null;
  insert into public.punch_audit (action, new_data, admin_email)
  values ('nuovo_pin', json_build_object('id', p_employee, 'name', v_name)::jsonb, v_admin);
  return json_build_object('id', p_employee, 'name', v_name, 'pin', v_pin);
end $$;

create or replace function public.admin_update_employee(p_employee uuid, p_name text, p_active boolean)
returns void language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin(); v_old jsonb;
begin
  if p_name is null or char_length(btrim(p_name)) = 0 then raise exception 'nome_mancante'; end if;
  select to_jsonb(e) - 'pin_hash' into v_old from public.employees e where id = p_employee;
  if v_old is null then raise exception 'dipendente_non_trovato'; end if;
  update public.employees set name = btrim(p_name), active = p_active where id = p_employee;
  if not p_active then
    update public.devices set revoked_at = now() where employee_id = p_employee and revoked_at is null;
  end if;
  insert into public.punch_audit (action, old_data, new_data, admin_email)
  values ('modifica_dipendente', v_old,
          json_build_object('id', p_employee, 'name', btrim(p_name), 'active', p_active)::jsonb, v_admin);
end $$;

create or replace function public.admin_revoke_device(p_device uuid)
returns void language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin();
begin
  update public.devices set revoked_at = now() where id = p_device and revoked_at is null;
  insert into public.punch_audit (action, new_data, admin_email)
  values ('dispositivo_disattivato', json_build_object('device_id', p_device)::jsonb, v_admin);
end $$;

create or replace function public.admin_add_punch(p_employee uuid, p_kind text, p_at timestamptz, p_note text)
returns bigint language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin(); v_id bigint; v_new jsonb;
begin
  if p_note is null or char_length(btrim(p_note)) = 0 then raise exception 'motivo_obbligatorio'; end if;
  insert into public.punches (employee_id, kind, punched_at, source, note, location_status)
  values (p_employee, p_kind, p_at, 'admin', btrim(p_note), 'disattivata')
  returning id into v_id;
  select to_jsonb(p) into v_new from public.punches p where id = v_id;
  insert into public.punch_audit (punch_id, action, new_data, admin_email)
  values (v_id, 'aggiunta', v_new, v_admin);
  return v_id;
end $$;

create or replace function public.admin_update_punch(p_id bigint, p_kind text, p_at timestamptz, p_note text)
returns void language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin(); v_old jsonb; v_new jsonb;
begin
  if p_note is null or char_length(btrim(p_note)) = 0 then raise exception 'motivo_obbligatorio'; end if;
  select to_jsonb(p) into v_old from public.punches p where id = p_id and deleted_at is null;
  if v_old is null then raise exception 'timbratura_non_trovata'; end if;
  update public.punches set kind = p_kind, punched_at = p_at, note = btrim(p_note) where id = p_id;
  select to_jsonb(p) into v_new from public.punches p where id = p_id;
  insert into public.punch_audit (punch_id, action, old_data, new_data, admin_email)
  values (p_id, 'modifica', v_old, v_new, v_admin);
end $$;

create or replace function public.admin_delete_punch(p_id bigint, p_note text)
returns void language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin(); v_old jsonb;
begin
  if p_note is null or char_length(btrim(p_note)) = 0 then raise exception 'motivo_obbligatorio'; end if;
  select to_jsonb(p) into v_old from public.punches p where id = p_id and deleted_at is null;
  if v_old is null then raise exception 'timbratura_non_trovata'; end if;
  update public.punches set deleted_at = now() where id = p_id;
  insert into public.punch_audit (punch_id, action, old_data, new_data, admin_email)
  values (p_id, 'eliminazione', v_old, json_build_object('motivo', btrim(p_note))::jsonb, v_admin);
end $$;

create or replace function public.admin_set_geolocation(p_enabled boolean)
returns void language plpgsql volatile security definer
set search_path = public
as $$
declare v_admin text := public._require_admin();
begin
  update public.settings set geolocation_enabled = p_enabled, updated_at = now() where id = 1;
  insert into public.punch_audit (action, new_data, admin_email)
  values ('posizione', json_build_object('attiva', p_enabled)::jsonb, v_admin);
end $$;

-- ---------------------------------------------------------------------
-- Backup: chiamata dall'archivio GitHub privato con un codice segreto.
-- Non contiene PIN né token dei dispositivi.
-- ---------------------------------------------------------------------
create or replace function public.backup_export(p_token text)
returns json language plpgsql volatile security definer
set search_path = public
as $$
begin
  if not exists (select 1 from public.backup_tokens where token_hash = public._sha256(coalesce(p_token, ''))) then
    raise exception 'non_autorizzato';
  end if;
  return json_build_object(
    'exported_at', now(),
    'employees',   coalesce((select json_agg(json_build_object('id', id, 'name', name, 'active', active, 'created_at', created_at) order by created_at) from public.employees), '[]'::json),
    'punches',     coalesce((select json_agg(p order by p.id) from public.punches p), '[]'::json),
    'punch_audit', coalesce((select json_agg(a order by a.id) from public.punch_audit a), '[]'::json),
    'devices',     coalesce((select json_agg(json_build_object('id', id, 'employee_id', employee_id, 'label', label, 'created_at', created_at, 'last_seen_at', last_seen_at, 'revoked_at', revoked_at) order by created_at) from public.devices), '[]'::json),
    'settings',    (select row_to_json(s) from public.settings s where id = 1)
  );
end $$;

-- ---------------------------------------------------------------------
-- Chi può chiamare cosa
-- ---------------------------------------------------------------------
do $$
declare f text;
begin
  foreach f in array array[
    'public._sha256(text)', 'public._client_ip()', 'public._random_pin()',
    'public._employee_by_pin(text)', 'public._unique_pin()', 'public._employee_state(uuid)',
    'public._device_auth(text)', 'public._require_admin()',
    'public.employee_login(text,text)', 'public.employee_status(text)',
    'public.employee_punch(text,text,double precision,double precision,double precision,text)',
    'public.employee_logout(text)',
    'public.admin_create_employee(text)', 'public.admin_reset_pin(uuid)',
    'public.admin_update_employee(uuid,text,boolean)', 'public.admin_revoke_device(uuid)',
    'public.admin_add_punch(uuid,text,timestamptz,text)', 'public.admin_update_punch(bigint,text,timestamptz,text)',
    'public.admin_delete_punch(bigint,text)', 'public.admin_set_geolocation(boolean)',
    'public.backup_export(text)'
  ] loop
    execute format('revoke all on function %s from public, anon, authenticated', f);
  end loop;
end $$;

grant execute on function public.employee_login(text,text) to anon, authenticated;
grant execute on function public.employee_status(text) to anon, authenticated;
grant execute on function public.employee_punch(text,text,double precision,double precision,double precision,text) to anon, authenticated;
grant execute on function public.employee_logout(text) to anon, authenticated;
grant execute on function public.backup_export(text) to anon;

grant execute on function public.admin_create_employee(text) to authenticated;
grant execute on function public.admin_reset_pin(uuid) to authenticated;
grant execute on function public.admin_update_employee(uuid,text,boolean) to authenticated;
grant execute on function public.admin_revoke_device(uuid) to authenticated;
grant execute on function public.admin_add_punch(uuid,text,timestamptz,text) to authenticated;
grant execute on function public.admin_update_punch(bigint,text,timestamptz,text) to authenticated;
grant execute on function public.admin_delete_punch(bigint,text) to authenticated;
grant execute on function public.admin_set_geolocation(boolean) to authenticated;

-- Codice per i backup: generato dal pannello, mostrato una sola volta e salvato
-- dall'amministratore come "secret" nell'archivio GitHub privato.
create or replace function public.admin_create_backup_token()
returns text language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare v_admin text := public._require_admin(); v_token text; v_n int;
begin
  v_token := encode(gen_random_bytes(32), 'hex');
  -- un solo codice valido alla volta: il nuovo sostituisce il precedente
  update public.backup_tokens set token_hash = public._sha256(v_token), created_at = now() where true;
  get diagnostics v_n = row_count;
  if v_n = 0 then
    insert into public.backup_tokens (token_hash) values (public._sha256(v_token));
  end if;
  insert into public.punch_audit (action, new_data, admin_email)
  values ('codice_backup', '{}'::jsonb, v_admin);
  return v_token;
end $$;

create or replace function public.admin_backup_configured()
returns boolean language plpgsql stable security definer
set search_path = public
as $$
begin
  perform public._require_admin();
  return exists (select 1 from public.backup_tokens bt where bt.created_at > 'epoch');
end $$;

revoke all on function public.admin_create_backup_token() from public, anon, authenticated;
revoke all on function public.admin_backup_configured() from public, anon, authenticated;
grant execute on function public.admin_create_backup_token() to authenticated;
grant execute on function public.admin_backup_configured() to authenticated;

-- =====================================================================

create or replace function public.employee_punch(
  p_token text, p_kind text,
  p_lat double precision default null, p_lng double precision default null,
  p_accuracy double precision default null, p_location_status text default null)
returns json language plpgsql volatile security definer
set search_path = public
as $$
declare
  a record;
  v_state text;
  v_geo boolean;
  v_status text;
  v_lat double precision; v_lng double precision; v_acc double precision;
begin
  select * into a from public._device_auth(p_token);
  perform pg_advisory_xact_lock(hashtext(a.employee_id::text));
  v_state := public._employee_state(a.employee_id);
  if not (
       (v_state = 'fuori'       and p_kind = 'entrata')
    or (v_state = 'in_servizio' and p_kind in ('inizio_pausa', 'uscita'))
    or (v_state = 'in_pausa'    and p_kind = 'fine_pausa')
  ) then
    raise exception 'timbratura_non_valida';
  end if;
  select geolocation_enabled into v_geo from public.settings where id = 1;
  if not v_geo then
    v_status := 'disattivata';
  elsif p_lat is not null and p_lng is not null
        and p_lat between -90 and 90 and p_lng between -180 and 180 then
    v_status := 'ok'; v_lat := p_lat; v_lng := p_lng;
    v_acc := case when p_accuracy >= 0 then least(p_accuracy, 1000000) end;
  else
    -- con la posizione attiva nelle impostazioni, senza coordinate non si timbra
    raise exception 'posizione_obbligatoria';
  end if;
  insert into public.punches (employee_id, kind, lat, lng, accuracy_m, location_status, device_id, source)
  values (a.employee_id, p_kind, v_lat, v_lng, v_acc, v_status, a.device_id, 'app');
  return public.employee_status(p_token);
end $$;

-- Timbrature del dipendente per un mese (formato AAAA-MM), ora italiana.
create or replace function public.employee_history(p_token text, p_month text)
returns json language plpgsql volatile security definer
set search_path = public
as $$
declare a record; v_start timestamptz; v_end timestamptz; v_first date;
begin
  select * into a from public._device_auth(p_token);
  if p_month is null or p_month !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' then raise exception 'mese_non_valido'; end if;
  v_start := (p_month || '-01')::date::timestamp at time zone 'Europe/Rome';
  v_end := ((p_month || '-01')::date + interval '1 month')::timestamp at time zone 'Europe/Rome';
  select (min(punched_at) at time zone 'Europe/Rome')::date into v_first
  from public.punches where employee_id = a.employee_id and deleted_at is null;
  return json_build_object(
    'month', p_month,
    'first_day', v_first,
    'punches', coalesce((
      select json_agg(json_build_object('kind', kind, 'at', punched_at, 'corrected', source = 'admin') order by punched_at, id)
      from public.punches
      where employee_id = a.employee_id and deleted_at is null
        and punched_at >= v_start and punched_at < v_end
    ), '[]'::json)
  );
end $$;

revoke all on function public.employee_history(text, text) from public, anon, authenticated;
grant execute on function public.employee_history(text, text) to anon, authenticated;
