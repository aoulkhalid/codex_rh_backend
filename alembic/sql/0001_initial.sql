-- ClubRH initial schema (PostgreSQL 14+). Single source of truth: also copied to database/schema.sql.
-- Run as the OWNER role. The runtime role "clubrh_app" only receives the grants at the bottom.

-- ───────────── Reference tables (fixed ids are relied upon by CHECK constraints) ─────────────
CREATE TABLE roles (
  id        smallint PRIMARY KEY,
  code      text NOT NULL UNIQUE,
  label_fr  text NOT NULL,
  is_bureau boolean NOT NULL
);
INSERT INTO roles (id, code, label_fr, is_bureau) VALUES
  (1,'president','Président',true),
  (2,'rh_manager','Responsable RH',true),
  (3,'vice_president','Vice-Président',true),
  (4,'treasurer','Trésorier',true),
  (5,'supervisor','Superviseur',true),
  (6,'coding_responsible','Responsable Cellule Coding',true),
  (7,'comm_event_responsible','Responsable Cellule Communication & Événement',true),
  (8,'media_responsible','Responsable Cellule Média',true),
  (9,'member','Membre',false);

CREATE TABLE cells (
  id          smallint PRIMARY KEY,
  code        text NOT NULL UNIQUE,
  name        text NOT NULL,
  description text NOT NULL DEFAULT ''
);
INSERT INTO cells (id, code, name, description) VALUES
  (1,'coding','Coding','Programmation, développement logiciel, projets techniques, formations techniques'),
  (2,'communication_event','Communication & Événement','Organisation d''événements, communication, logistique, coordination, activités du club'),
  (3,'media','Média','Design graphique, photographie, vidéo, réseaux sociaux, couverture d''événements');

CREATE TABLE evaluation_categories (
  id       smallint PRIMARY KEY,
  code     text NOT NULL UNIQUE,
  label_fr text NOT NULL
);
INSERT INTO evaluation_categories (id, code, label_fr) VALUES
  (1,'participation','Participation'),(2,'responsibility','Responsabilité'),
  (3,'teamwork','Travail d''équipe'),(4,'deadlines','Respect des délais'),
  (5,'communication','Communication'),(6,'quality','Qualité du travail'),
  (7,'initiative','Initiative');

-- ───────────── Users & authentication ─────────────
CREATE TABLE users (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  full_name            text NOT NULL CHECK (length(btrim(full_name)) BETWEEN 2 AND 150),
  email                text NOT NULL CHECK (email = lower(email) AND position('@' in email) > 1),
  password_hash        text NOT NULL,
  role_id              smallint NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  cell_id              smallint REFERENCES cells(id) ON DELETE RESTRICT,
  status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
  must_change_password boolean NOT NULL DEFAULT true,
  failed_login_count   integer NOT NULL DEFAULT 0,
  locked_until         timestamptz,
  created_by           uuid REFERENCES users(id) ON DELETE RESTRICT,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  last_login_at        timestamptz,
  deactivated_at       timestamptz,
  -- every ordinary member belongs to exactly one cell
  CONSTRAINT ck_member_has_cell CHECK (role_id <> 9 OR cell_id IS NOT NULL),
  -- cell responsibles must belong to their own cell
  CONSTRAINT ck_responsible_cell CHECK (
    (role_id <> 6 OR cell_id = 1) AND (role_id <> 7 OR cell_id = 2) AND (role_id <> 8 OR cell_id = 3)),
  CONSTRAINT ck_deactivated_consistent CHECK ((status = 'inactive') = (deactivated_at IS NOT NULL))
);
CREATE UNIQUE INDEX uq_users_email ON users (email);
-- each Bureau position has at most one ACTIVE holder
CREATE UNIQUE INDEX uq_users_active_bureau_role ON users (role_id) WHERE role_id <> 9 AND status = 'active';
CREATE INDEX ix_users_role ON users (role_id);
CREATE INDEX ix_users_cell ON users (cell_id);
CREATE INDEX ix_users_status ON users (status);
CREATE INDEX ix_users_name ON users (lower(full_name));

CREATE TABLE sessions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  token_hash   text NOT NULL UNIQUE,          -- sha256 of the cookie value; raw token never stored
  csrf_token   text NOT NULL,
  ip_address   text,
  user_agent   text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz
);
CREATE INDEX ix_sessions_user ON sessions (user_id);

CREATE TABLE password_reset_tokens (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_prt_user ON password_reset_tokens (user_id);

-- ───────────── Tasks ─────────────
CREATE TABLE tasks (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title       text NOT NULL CHECK (length(btrim(title)) > 0),
  description text NOT NULL DEFAULT '',
  status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_progress','completed','cancelled','overdue')),
  priority    text NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high','urgent')),
  deadline    timestamptz,
  cell_id     smallint REFERENCES cells(id) ON DELETE RESTRICT,
  created_by  uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  completion_report text
);
CREATE INDEX ix_tasks_status ON tasks (status);
CREATE INDEX ix_tasks_cell ON tasks (cell_id);
CREATE INDEX ix_tasks_deadline ON tasks (deadline);

CREATE TABLE task_assignments (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id     uuid NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  assigned_by uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  assigned_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (task_id, user_id)
);
CREATE INDEX ix_ta_user ON task_assignments (user_id);

CREATE TABLE task_comments (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id    uuid NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
  author_id  uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  body       text NOT NULL CHECK (length(btrim(body)) > 0),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_tc_task ON task_comments (task_id);

-- ───────────── Evaluations (append-only) ─────────────
CREATE TABLE evaluations (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  seq            bigint GENERATED ALWAYS AS IDENTITY UNIQUE,   -- total order of evaluations
  member_id      uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  evaluator_id   uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  previous_score numeric(3,1) NOT NULL CHECK (previous_score BETWEEN 0 AND 10),
  new_score      numeric(3,1) NOT NULL CHECK (new_score BETWEEN 0 AND 10),
  comment        text NOT NULL CHECK (length(btrim(comment)) > 0),   -- mandatory
  category_id    smallint REFERENCES evaluation_categories(id) ON DELETE RESTRICT,
  task_id        uuid REFERENCES tasks(id) ON DELETE RESTRICT,
  created_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT ck_no_self_evaluation CHECK (member_id <> evaluator_id)
);
CREATE INDEX ix_eval_member ON evaluations (member_id, seq DESC);
CREATE INDEX ix_eval_evaluator ON evaluations (evaluator_id);

-- current score = new_score of the latest evaluation, else the initial 5.0
CREATE VIEW current_scores AS
SELECT u.id AS user_id,
       COALESCE((SELECT e.new_score FROM evaluations e WHERE e.member_id = u.id ORDER BY e.seq DESC LIMIT 1), 5.0)::numeric(3,1) AS score
FROM users u;

CREATE TABLE evaluation_observations (   -- cell responsibles' observations (cannot change scores)
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id   uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  author_id   uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  body        text NOT NULL CHECK (length(btrim(body)) > 0),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_obs_member ON evaluation_observations (member_id);

CREATE TABLE administrative_decisions (   -- append-only
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id     uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  president_id  uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  decision_type text NOT NULL CHECK (length(btrim(decision_type)) > 0),
  reason        text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at    timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX ix_ad_member ON administrative_decisions (member_id);

-- ───────────── Notifications ─────────────
CREATE TABLE notifications (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  title      text NOT NULL,
  message    text NOT NULL,
  is_read    boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_notif_user ON notifications (user_id, is_read, created_at DESC);

-- ───────────── Audit log (append-only, hash-chained) ─────────────
CREATE TABLE audit_logs (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  actor_id    uuid REFERENCES users(id) ON DELETE RESTRICT,   -- NULL for anonymous events (failed login)
  actor_role  text,
  action      text NOT NULL,
  target_type text,
  target_id   uuid,
  old_values  jsonb,
  new_values  jsonb,
  reason      text,
  ip_address  text,
  user_agent  text,
  request_id  text,
  created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  prev_hash   text NOT NULL,
  row_hash    text NOT NULL
);
CREATE INDEX ix_audit_created ON audit_logs (created_at DESC);
CREATE INDEX ix_audit_actor ON audit_logs (actor_id);
CREATE INDEX ix_audit_action ON audit_logs (action);
CREATE INDEX ix_audit_target ON audit_logs (target_type, target_id);

CREATE FUNCTION audit_row_hash(r audit_logs, prev text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(concat_ws('|', prev, r.id::text, coalesce(r.actor_id::text,''),
    coalesce(r.actor_role,''), r.action, coalesce(r.target_type,''), coalesce(r.target_id::text,''),
    coalesce(r.old_values::text,''), coalesce(r.new_values::text,''), coalesce(r.reason,''),
    to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US')), 'UTF8')), 'hex')
$$;

CREATE FUNCTION audit_chain_before_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_hash text;
BEGIN
  PERFORM pg_advisory_xact_lock(727001);              -- serialise chain extension
  SELECT row_hash INTO last_hash FROM audit_logs ORDER BY seq DESC LIMIT 1;
  NEW.prev_hash := coalesce(last_hash, repeat('0', 64));
  NEW.row_hash  := audit_row_hash(NEW, NEW.prev_hash);
  RETURN NEW;
END $$;
CREATE TRIGGER trg_audit_chain BEFORE INSERT ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION audit_chain_before_insert();

-- returns NULL if the chain is intact, otherwise the seq of the first broken row
CREATE FUNCTION verify_audit_chain() RETURNS bigint LANGUAGE plpgsql STABLE AS $$
DECLARE r audit_logs; expected_prev text := repeat('0', 64);
BEGIN
  FOR r IN SELECT * FROM audit_logs ORDER BY seq LOOP
    IF r.prev_hash <> expected_prev OR r.row_hash <> audit_row_hash(r, r.prev_hash) THEN
      RETURN r.seq;
    END IF;
    expected_prev := r.row_hash;
  END LOOP;
  RETURN NULL;
END $$;

-- ───────────── Immutability guards ─────────────
CREATE FUNCTION forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% on % is forbidden: table is append-only', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'integrity_constraint_violation';
END $$;

CREATE TRIGGER trg_audit_immutable BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_audit_no_truncate BEFORE TRUNCATE ON audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_eval_immutable BEFORE UPDATE OR DELETE ON evaluations
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_eval_no_truncate BEFORE TRUNCATE ON evaluations
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_obs_immutable BEFORE UPDATE OR DELETE ON evaluation_observations
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_decisions_immutable BEFORE UPDATE OR DELETE ON administrative_decisions
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
-- accounts are deactivated, never physically deleted
CREATE TRIGGER trg_users_no_delete BEFORE DELETE ON users
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER trg_users_no_truncate BEFORE TRUNCATE ON users
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

-- ───────────── Least-privilege grants for the runtime role ─────────────
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clubrh_app') THEN
    GRANT USAGE ON SCHEMA public TO clubrh_app;
    GRANT SELECT ON roles, cells, evaluation_categories, current_scores TO clubrh_app;
    GRANT SELECT, INSERT, UPDATE ON users, tasks, notifications, sessions, password_reset_tokens TO clubrh_app;
    GRANT DELETE ON sessions, password_reset_tokens TO clubrh_app;      -- housekeeping only
    GRANT SELECT, INSERT, UPDATE, DELETE ON task_assignments TO clubrh_app;
    GRANT SELECT, INSERT ON task_comments, evaluation_observations TO clubrh_app;
    -- append-only tables: NO update / delete / truncate
    GRANT SELECT, INSERT ON audit_logs, evaluations, administrative_decisions TO clubrh_app;
    GRANT EXECUTE ON FUNCTION verify_audit_chain() TO clubrh_app;
  END IF;
END $$;
