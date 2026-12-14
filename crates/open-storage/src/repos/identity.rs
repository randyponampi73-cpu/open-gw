use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRecord {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub is_default: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMemberRecord {
    pub workspace_id: String,
    pub user_id: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub id: String,
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub is_default: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct BootstrapParams {
    pub admin_user_id: String,
    pub admin_username: String,
    pub admin_email: Option<String>,
    pub admin_password_hash: String,
    pub workspace_id: String,
    pub workspace_slug: String,
    pub workspace_name: String,
    pub project_id: String,
    pub project_slug: String,
    pub project_name: String,
    pub canary_secret_id: String,
    pub canary_key_id: String,
    pub canary_aad_context: String,
    pub canary_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NewProject {
    pub id: String,
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub is_default: bool,
}

#[derive(Debug, Clone)]
pub struct NewWorkspaceUser<'a> {
    pub user_id: &'a str,
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub password_hash: &'a str,
    pub role: &'a str,
    pub workspace_id: &'a str,
    pub workspace_role: &'a str,
}

impl Database {
    /// Returns the number of active admin accounts in the database.
    pub async fn count_admins(&self) -> Result<u64, StorageError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        )
        .fetch_one(self.pool())
        .await?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Atomically initializes the first admin user, default workspace, workspace membership,
    /// default project, and encryption canary inside a single SQLite transaction.
    pub async fn bootstrap_initial_setup(
        &self,
        params: &BootstrapParams,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;

        sqlx::query!(
            r#"
            INSERT INTO users (id, username, email, password_hash, role, is_active, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, 'admin', 1, ?5, ?5)
            "#,
            params.admin_user_id,
            params.admin_username,
            params.admin_email,
            params.admin_password_hash,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO workspaces (id, slug, name, is_default, created_at, updated_at)
            VALUES (?1, ?2, ?3, 1, ?4, ?4)
            "#,
            params.workspace_id,
            params.workspace_slug,
            params.workspace_name,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO workspace_members (workspace_id, user_id, role, created_at)
            VALUES (?1, ?2, 'owner', ?3)
            "#,
            params.workspace_id,
            params.admin_user_id,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO projects (id, workspace_id, slug, name, is_default, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)
            "#,
            params.project_id,
            params.workspace_id,
            params.project_slug,
            params.project_name,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO encrypted_secrets (id, workspace_id, purpose, aad_context, key_id, ciphertext, created_at, updated_at)
            VALUES (?1, ?2, 'system_canary', ?3, ?4, ?5, ?6, ?6)
            "#,
            params.canary_secret_id,
            params.workspace_id,
            params.canary_aad_context,
            params.canary_key_id,
            params.canary_ciphertext,
            now
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Creates a user account and attaches them to a workspace atomically.
    pub async fn create_user_in_workspace(
        &self,
        input: &NewWorkspaceUser<'_>,
    ) -> Result<UserRecord, StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;

        sqlx::query!(
            r#"
            INSERT INTO users (id, username, email, password_hash, role, is_active, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)
            "#,
            input.user_id,
            input.username,
            input.email,
            input.password_hash,
            input.role,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO workspace_members (workspace_id, user_id, role, created_at)
            VALUES (?1, ?2, ?3, ?4)
            "#,
            input.workspace_id,
            input.user_id,
            input.workspace_role,
            now
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(UserRecord {
            id: input.user_id.to_owned(),
            username: input.username.to_owned(),
            email: input.email.map(str::to_owned),
            password_hash: input.password_hash.to_owned(),
            role: input.role.to_owned(),
            is_active: true,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
            FROM users
            WHERE username = ?1
            "#,
            username
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| UserRecord {
            id: r.id,
            username: r.username,
            email: r.email,
            password_hash: r.password_hash,
            role: r.role,
            is_active: r.is_active != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
            FROM users
            WHERE id = ?1
            "#,
            user_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| UserRecord {
            id: r.id,
            username: r.username,
            email: r.email,
            password_hash: r.password_hash,
            role: r.role,
            is_active: r.is_active != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn create_workspace(
        &self,
        id: &str,
        slug: &str,
        name: &str,
        is_default: bool,
    ) -> Result<WorkspaceRecord, StorageError> {
        let now = now_rfc3339()?;
        let is_default_int = i64::from(is_default);
        sqlx::query!(
            r#"
            INSERT INTO workspaces (id, slug, name, is_default, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?5)
            "#,
            id,
            slug,
            name,
            is_default_int,
            now
        )
        .execute(self.pool())
        .await?;

        Ok(WorkspaceRecord {
            id: id.to_owned(),
            slug: slug.to_owned(),
            name: name.to_owned(),
            is_default,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub async fn find_default_workspace(&self) -> Result<Option<WorkspaceRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, slug, name, is_default, created_at, updated_at
            FROM workspaces
            WHERE is_default = 1
            LIMIT 1
            "#
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| WorkspaceRecord {
            id: r.id,
            slug: r.slug,
            name: r.name,
            is_default: r.is_default != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn find_workspace_membership(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<WorkspaceMemberRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT workspace_id, user_id, role, created_at
            FROM workspace_members
            WHERE workspace_id = ?1 AND user_id = ?2
            "#,
            workspace_id,
            user_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| WorkspaceMemberRecord {
            workspace_id: r.workspace_id,
            user_id: r.user_id,
            role: r.role,
            created_at: r.created_at,
        }))
    }

    pub async fn list_user_workspaces(
        &self,
        user_id: &str,
    ) -> Result<Vec<(WorkspaceRecord, String)>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT w.id, w.slug, w.name, w.is_default, w.created_at, w.updated_at, m.role AS member_role
            FROM workspaces w
            INNER JOIN workspace_members m ON m.workspace_id = w.id
            WHERE m.user_id = ?1
            ORDER BY w.is_default DESC, w.created_at ASC
            "#,
            user_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                (
                    WorkspaceRecord {
                        id: r.id,
                        slug: r.slug,
                        name: r.name,
                        is_default: r.is_default != 0,
                        created_at: r.created_at,
                        updated_at: r.updated_at,
                    },
                    r.member_role,
                )
            })
            .collect())
    }

    pub async fn create_project(&self, input: &NewProject) -> Result<ProjectRecord, StorageError> {
        let now = now_rfc3339()?;
        let is_default_int = i64::from(input.is_default);
        sqlx::query!(
            r#"
            INSERT INTO projects (id, workspace_id, slug, name, is_default, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            "#,
            input.id,
            input.workspace_id,
            input.slug,
            input.name,
            is_default_int,
            now
        )
        .execute(self.pool())
        .await?;

        Ok(ProjectRecord {
            id: input.id.clone(),
            workspace_id: input.workspace_id.clone(),
            slug: input.slug.clone(),
            name: input.name.clone(),
            is_default: input.is_default,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub async fn list_projects_in_workspace(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ProjectRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, slug, name, is_default, created_at, updated_at
            FROM projects
            WHERE workspace_id = ?1
            ORDER BY is_default DESC, created_at ASC
            "#,
            workspace_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProjectRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                slug: r.slug,
                name: r.name,
                is_default: r.is_default != 0,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Finds a project strictly scoped to `workspace_id` by project `id` or `slug`.
    pub async fn find_project_in_workspace(
        &self,
        workspace_id: &str,
        id_or_slug: &str,
    ) -> Result<Option<ProjectRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, slug, name, is_default, created_at, updated_at
            FROM projects
            WHERE workspace_id = ?1 AND (id = ?2 OR slug = ?2)
            LIMIT 1
            "#,
            workspace_id,
            id_or_slug
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| ProjectRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            slug: r.slug,
            name: r.name,
            is_default: r.is_default != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }
}
