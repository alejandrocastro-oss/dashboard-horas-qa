-- =====================================================================
-- Prenómina QA — tablas, RLS y acceso
-- Proyecto Supabase: qa-audit-hub (xvlrnhirysrxktnwqmkd)
--
-- Reglas:
--   * Solo entran los correos dados de alta en public.prenomina_acceso.
--   * rol 'qa'         -> ve, guarda y borra SOLO su propia prenómina.
--   * rol 'supervisor' -> ve las de todos (solo lectura).
--   * El correo se toma de auth.users y debe estar confirmado (Google lo
--     confirma), para que nadie pueda registrarse con el correo de otro.
--   * Los totales los calcula la base de datos (columnas generadas).
--
-- Aplicado en prod 2026-12-02 (migraciones prenomina_qa y prenomina_qa_permisos).
-- Se puede volver a correr: usa IF NOT EXISTS / OR REPLACE / DROP POLICY IF EXISTS.
-- =====================================================================

-- 1) Lista de acceso -----------------------------------------------------
create table if not exists public.prenomina_acceso (
  email             text primary key check (email = lower(email)),
  nombre_dashboard  text not null,   -- igual que aparece en el dashboard de horas
  rol               text not null check (rol in ('qa', 'supervisor')),
  activo            boolean not null default true,
  created_at        timestamptz not null default now()
);

-- 2) Prenóminas guardadas ------------------------------------------------
create table if not exists public.prenominas (
  id               uuid primary key default gen_random_uuid(),
  owner_email      text not null references public.prenomina_acceso(email),
  colaborador      text not null,
  periodo          text not null,               -- ej. '2026-11-16_2026-11-30'
  periodo_label    text not null,               -- ej. 'Nov 16 – Nov 30, 2026'
  horas_normales   numeric(8,2)  not null default 0 check (horas_normales >= 0),
  horas_feriado    numeric(8,2)  not null default 0 check (horas_feriado >= 0),
  tarifa_hora      numeric(10,2) not null default 0 check (tarifa_hora >= 0),     -- USD
  tarifa_feriado   numeric(10,2) not null default 0 check (tarifa_feriado >= 0),  -- USD
  tipo_cambio      numeric(10,4) not null default 0 check (tipo_cambio >= 0),     -- MXN por 1 USD
  pago_normal_usd  numeric(12,2) generated always as (round(horas_normales * tarifa_hora, 2)) stored,
  pago_feriado_usd numeric(12,2) generated always as (round(horas_feriado * tarifa_feriado, 2)) stored,
  total_usd        numeric(12,2) generated always as (round(horas_normales * tarifa_hora + horas_feriado * tarifa_feriado, 2)) stored,
  total_mxn        numeric(14,2) generated always as (round((horas_normales * tarifa_hora + horas_feriado * tarifa_feriado) * tipo_cambio, 2)) stored,
  notas            text check (char_length(notas) <= 500),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  unique (owner_email, periodo)
);

-- 3) Helpers (SECURITY DEFINER para no depender de RLS en auth.users) ----
create or replace function public.prenomina_email()
returns text
language sql stable security definer set search_path = public, auth
as $$
  select lower(u.email)
  from auth.users u
  where u.id = auth.uid()
    and u.email_confirmed_at is not null
$$;

create or replace function public.prenomina_rol()
returns text
language sql stable security definer set search_path = public, auth
as $$
  select a.rol
  from public.prenomina_acceso a
  where a.email = public.prenomina_email()
    and a.activo
$$;

revoke all on function public.prenomina_email() from public, anon;
revoke all on function public.prenomina_rol()   from public, anon;
grant execute on function public.prenomina_email() to authenticated;
grant execute on function public.prenomina_rol()   to authenticated;

-- 4) Trigger: el dueño y el nombre los pone la base, no el navegador -----
create or replace function public.prenominas_set_owner()
returns trigger
language plpgsql security definer set search_path = public, auth
as $$
declare
  v_email text := public.prenomina_email();
  v_nombre text;
begin
  select nombre_dashboard into v_nombre
  from public.prenomina_acceso
  where email = v_email and activo and rol = 'qa';

  if v_nombre is null then
    raise exception 'Sin acceso para guardar prenómina';
  end if;

  new.owner_email := v_email;
  new.colaborador := v_nombre;
  new.updated_at  := now();
  if tg_op = 'INSERT' then
    new.created_at := now();
  end if;
  return new;
end;
$$;

drop trigger if exists prenominas_set_owner on public.prenominas;
create trigger prenominas_set_owner
  before insert or update on public.prenominas
  for each row execute function public.prenominas_set_owner();

-- 5) RLS -----------------------------------------------------------------
alter table public.prenomina_acceso enable row level security;
alter table public.prenominas       enable row level security;

drop policy if exists prenomina_acceso_select on public.prenomina_acceso;
create policy prenomina_acceso_select on public.prenomina_acceso
  for select to authenticated
  using (email = public.prenomina_email() or public.prenomina_rol() = 'supervisor');

drop policy if exists prenominas_select on public.prenominas;
create policy prenominas_select on public.prenominas
  for select to authenticated
  using (
    public.prenomina_rol() = 'supervisor'
    or (public.prenomina_rol() = 'qa' and owner_email = public.prenomina_email())
  );

drop policy if exists prenominas_insert on public.prenominas;
create policy prenominas_insert on public.prenominas
  for insert to authenticated
  with check (public.prenomina_rol() = 'qa' and owner_email = public.prenomina_email());

drop policy if exists prenominas_update on public.prenominas;
create policy prenominas_update on public.prenominas
  for update to authenticated
  using      (public.prenomina_rol() = 'qa' and owner_email = public.prenomina_email())
  with check (public.prenomina_rol() = 'qa' and owner_email = public.prenomina_email());

drop policy if exists prenominas_delete on public.prenominas;
create policy prenominas_delete on public.prenominas
  for delete to authenticated
  using (public.prenomina_rol() = 'qa' and owner_email = public.prenomina_email());

revoke all on function public.prenominas_set_owner() from public, anon, authenticated;
revoke all on public.prenomina_acceso from anon, authenticated;
revoke all on public.prenominas       from anon, authenticated;
grant select on public.prenomina_acceso to authenticated;
grant select, insert, update, delete on public.prenominas to authenticated;

-- 6) Alta de personas ----------------------------------------------------
-- Los correos reales NO van en este repo (es público). Se dan de alta en el
-- SQL Editor de Supabase con este formato; nombre_dashboard debe coincidir
-- exacto con el nombre de la hoja de horas.
--
-- insert into public.prenomina_acceso (email, nombre_dashboard, rol) values
--   ('nombre.apellido@remotics.io', 'Nombre Apellido', 'qa'),
--   ('supervisor@remotics.io',      'Nombre Supervisor', 'supervisor')
-- on conflict (email) do update
--   set nombre_dashboard = excluded.nombre_dashboard, rol = excluded.rol, activo = true;
--
-- Baja:  update public.prenomina_acceso set activo = false where email = '...';
