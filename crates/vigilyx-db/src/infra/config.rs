//! Config KV storage

use anyhow::Result;

use crate::VigilDb;

impl VigilDb {
    /// Read config value from config table
    pub async fn get_config(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String,)> = sqlx::query_as("SELECT value FROM config WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|(v,)| v))
    }

    /// Set config value in config table
    pub async fn set_config(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO config (key, value) VALUES ($1, $2) \
             ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Write a validated config update only if its original snapshot is current.
    pub async fn set_config_if_unchanged(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool> {
        let result =
            match expected {
                Some(previous) => {
                    sqlx::query("UPDATE config SET value = $2 WHERE key = $1 AND value = $3")
                        .bind(key)
                        .bind(value)
                        .bind(previous)
                        .execute(&self.pool)
                        .await?
                }
                None => sqlx::query(
                    "INSERT INTO config (key, value) VALUES ($1, $2) ON CONFLICT(key) DO NOTHING",
                )
                .bind(key)
                .bind(value)
                .execute(&self.pool)
                .await?,
            };
        Ok(result.rows_affected() == 1)
    }

    // SEC (M-1, 2026-08-15): the global `bump_auth_token_version` was removed.
    // Session revocation is per user (`bump_platform_user_token_version`),
    // per role (`bump_platform_role_token_versions`) or all users
    // (`bump_all_platform_user_token_versions`) — a single global counter let
    // any user's logout invalidate every operator's session.
}
