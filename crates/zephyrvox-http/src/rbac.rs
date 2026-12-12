use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zephyrvox_types::{EntityVersion, Etag, Permission, Role, RoleKey, Scope, Snowflake};
use zephyrvox_wire::Page;

use crate::{
    ApiClient, ApiResponse, HttpError, HttpMethod, PageQuery, pagination::format_query_path,
};

/// Role binding associating one user with a role at a specific [`Scope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBinding {
    /// Binding Snowflake ID.
    pub id: Snowflake,
    /// Bound user ID.
    pub user_id: Snowflake,
    /// Role key.
    pub role_key: RoleKey,
    /// Scope where the role applies.
    pub scope: Scope,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: i64,
}

/// Effective and optional local permission configuration at one [`Scope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionConfig {
    /// Queried scope.
    pub scope: Scope,
    /// Local override map if configured at this exact scope.
    pub local: Option<BTreeMap<RoleKey, Vec<Permission>>>,
    /// Local config version if configured at this exact scope.
    pub local_version: Option<EntityVersion>,
    /// Scope from which effective permissions were inherited.
    pub source: Scope,
    /// Version of the source config.
    pub source_version: EntityVersion,
    /// Effective permissions granted to each role at `scope`.
    pub effective: BTreeMap<RoleKey, Vec<Permission>>,
    /// Strong entity tag for `If-Match`.
    pub etag: Etag,
}

/// Result returned by `POST /api/v1/owner/transfer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerTransfer {
    /// Former server owner user ID.
    pub previous_owner_id: Snowflake,
    /// New server owner user ID.
    pub new_owner_id: Snowflake,
}

/// Request payload for `POST /api/v1/rbac/roles`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateRoleRequest {
    /// Unique role key.
    pub key: RoleKey,
    /// Display name.
    pub display_name: String,
    /// Hierarchy rank.
    pub rank: i64,
}

/// Request payload for `PATCH /api/v1/rbac/roles/:key`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateRoleRequest {
    /// Optional updated display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Optional updated rank.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rank: Option<i64>,
}

/// Query filter for `GET /api/v1/rbac/bindings`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListBindingsQuery {
    /// Optional user filter.
    pub user_id: Option<Snowflake>,
    /// Optional scope filter.
    pub scope: Option<Scope>,
    /// Pagination options.
    pub page: PageQuery,
}

/// Request payload for `POST /api/v1/rbac/bindings`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateBindingRequest {
    /// Target user ID.
    pub user_id: Snowflake,
    /// Role key to bind.
    pub role_key: RoleKey,
    /// Scope of the binding.
    pub scope: Scope,
}

/// RBAC control-plane and ownership transfer API (`/api/v1/rbac/*`, `/api/v1/owner/transfer`).
pub struct RbacApi<'a> {
    client: &'a ApiClient,
}

impl<'a> RbacApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Lists role definitions with unified pagination (`GET /api/v1/rbac/roles`).
    pub async fn list_roles(&self, page: PageQuery) -> Result<ApiResponse<Page<Role>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path("rbac/roles", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Creates a custom role (`POST /api/v1/rbac/roles`).
    pub async fn create_role(
        &self,
        request: CreateRoleRequest,
    ) -> Result<ApiResponse<Role>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Post, "rbac/roles", Some(&request), None, true)
            .await
    }

    /// Updates a custom role (`PATCH /api/v1/rbac/roles/:key`), requiring its current [`Etag`].
    pub async fn update_role(
        &self,
        key: &RoleKey,
        if_match: &Etag,
        request: UpdateRoleRequest,
    ) -> Result<ApiResponse<Role>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Patch,
                &format!("rbac/roles/{key}"),
                Some(&request),
                Some(if_match),
                true,
            )
            .await
    }

    /// Deletes an unreferenced custom role (`DELETE /api/v1/rbac/roles/:key`), requiring its current [`Etag`].
    pub async fn delete_role(
        &self,
        key: &RoleKey,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("rbac/roles/{key}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }

    /// Lists role bindings with unified pagination (`GET /api/v1/rbac/bindings`).
    pub async fn list_bindings(
        &self,
        query: ListBindingsQuery,
    ) -> Result<ApiResponse<Page<RoleBinding>>, HttpError> {
        let mut pairs = Vec::new();
        if let Some(user_id) = query.user_id {
            pairs.push(("user_id", user_id.to_string()));
        }
        if let Some(scope) = query.scope {
            pairs.push(("scope_type", scope.scope_type().to_owned()));
            if let Some(id) = scope.id() {
                pairs.push(("scope_id", id.to_string()));
            }
        }
        query.page.append_pairs(&mut pairs);
        let path = format_query_path("rbac/bindings", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Creates a role binding (`POST /api/v1/rbac/bindings`).
    pub async fn create_binding(
        &self,
        request: CreateBindingRequest,
    ) -> Result<ApiResponse<RoleBinding>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Post, "rbac/bindings", Some(&request), None, true)
            .await
    }

    /// Deletes a role binding (`DELETE /api/v1/rbac/bindings/:id`).
    pub async fn delete_binding(&self, id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("rbac/bindings/{id}"),
                None::<&()>,
                None,
                true,
            )
            .await
    }

    /// Reads the effective and local permission config at `scope` (`GET /api/v1/rbac/config`).
    pub async fn get_config(
        &self,
        scope: Scope,
    ) -> Result<ApiResponse<PermissionConfig>, HttpError> {
        let mut pairs = vec![("scope_type", scope.scope_type().to_owned())];
        if let Some(id) = scope.id() {
            pairs.push(("scope_id", id.to_string()));
        }
        let path = format_query_path("rbac/config", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Replaces the local permission config at `scope` (`PUT /api/v1/rbac/config`), requiring `if_match`.
    pub async fn update_config(
        &self,
        scope: Scope,
        if_match: &Etag,
        config: BTreeMap<RoleKey, Vec<Permission>>,
    ) -> Result<ApiResponse<PermissionConfig>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            scope: Scope,
            config: &'r BTreeMap<RoleKey, Vec<Permission>>,
        }
        let body = Wire {
            scope,
            config: &config,
        };
        self.client
            .send_json_authed(
                HttpMethod::Put,
                "rbac/config",
                Some(&body),
                Some(if_match),
                true,
            )
            .await
    }

    /// Resets the permission config at `scope` to inherited/default grants (`POST /api/v1/rbac/config/reset`).
    pub async fn reset_config(
        &self,
        scope: Scope,
        if_match: &Etag,
    ) -> Result<ApiResponse<PermissionConfig>, HttpError> {
        #[derive(Serialize)]
        struct Wire {
            scope: Scope,
        }
        self.client
            .send_json_authed(
                HttpMethod::Post,
                "rbac/config/reset",
                Some(&Wire { scope }),
                Some(if_match),
                true,
            )
            .await
    }

    /// Transfers server ownership to `target_user_id` (`POST /api/v1/owner/transfer`).
    pub async fn transfer_owner(
        &self,
        target_user_id: Snowflake,
    ) -> Result<ApiResponse<OwnerTransfer>, HttpError> {
        #[derive(Serialize)]
        struct Wire {
            target_user_id: Snowflake,
        }
        self.client
            .send_json_authed(
                HttpMethod::Post,
                "owner/transfer",
                Some(&Wire { target_user_id }),
                None,
                true,
            )
            .await
    }
}
