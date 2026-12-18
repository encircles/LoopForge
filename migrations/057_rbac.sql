-- Organization RBAC, an optional feature switched on by AGENTFLOW_RBAC_ENABLED.
-- Optional additive DDL. GORM startup adds these tables automatically.
-- Nothing here grants access: no role is created, and while the feature is off
-- no request path reads these tables. rbac_meta holds the revision counter that
-- every write bumps, so each process can tell when its snapshot is stale.
CREATE TABLE IF NOT EXISTS rbac_departments (
 id varchar(128) PRIMARY KEY, source varchar(32) NOT NULL, external_id varchar(64) NOT NULL,
 parent_id varchar(128) NOT NULL DEFAULT '', name varchar(255) NOT NULL, path text,
 depth bigint NOT NULL DEFAULT 0, sort_order bigint NOT NULL DEFAULT 0,
 active tinyint(1) NOT NULL DEFAULT 1, created_at datetime(3), updated_at datetime(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_department_members (
 department_id varchar(128) NOT NULL, external_user_id varchar(128) NOT NULL,
 source varchar(32) NOT NULL, name varchar(128) NOT NULL DEFAULT '',
 user_id bigint NOT NULL DEFAULT 0, created_at datetime(3), updated_at datetime(3),
 PRIMARY KEY (department_id, external_user_id), KEY idx_rbac_dept_members_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_external_identities (
 source varchar(32) NOT NULL, external_user_id varchar(128) NOT NULL, user_id bigint NOT NULL,
 external_name varchar(128) NOT NULL DEFAULT '', created_by bigint NOT NULL DEFAULT 0,
 created_at datetime(3), updated_at datetime(3),
 PRIMARY KEY (source, external_user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_roles (
 id varchar(64) PRIMARY KEY, name varchar(64) NOT NULL, description varchar(255) NOT NULL DEFAULT '',
 permissions json, data_scope varchar(32) NOT NULL DEFAULT 'dept', department_ids json, user_ids json,
 created_by bigint NOT NULL DEFAULT 0, created_at datetime(3), updated_at datetime(3),
 UNIQUE KEY uq_rbac_roles_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_project_departments (
 project_id varchar(64) NOT NULL, department_id varchar(128) NOT NULL,
 created_by bigint NOT NULL DEFAULT 0, created_at datetime(3),
 PRIMARY KEY (project_id, department_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_sync_sources (
 id varchar(32) PRIMARY KEY, kind varchar(32) NOT NULL, app_key varchar(128) NOT NULL DEFAULT '',
 app_secret text, root_department_id varchar(64) NOT NULL DEFAULT '1',
 match_by varchar(32) NOT NULL DEFAULT 'login_name', interval_minutes bigint NOT NULL DEFAULT 60,
 lease_until datetime(3), lease_by varchar(128) NOT NULL DEFAULT '',
 last_sync_started_at datetime(3), last_sync_finished_at datetime(3),
 last_sync_status varchar(16) NOT NULL DEFAULT '', last_sync_error text, last_sync_counts json,
 created_at datetime(3), updated_at datetime(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS rbac_meta (
 id bigint PRIMARY KEY, revision bigint NOT NULL DEFAULT 0, updated_at datetime(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT IGNORE INTO rbac_meta (id, revision) VALUES (1, 0);
