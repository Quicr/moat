// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Database query functions for users, rooms, members, and invites.
//!
//! All queries use parameterized statements via sqlx to prevent SQL injection.

use sqlx::PgPool;
use uuid::Uuid;

use super::{MemberRole, Room, RoomInvite, RoomMember, RoomScope, ScopeAccess, User};
use chrono::{DateTime, Utc};

pub async fn upsert_user(
    pool: &PgPool,
    email: &str,
    idp_provider: &str,
    idp_subject: &str,
    display_name: Option<&str>,
) -> Result<User, sqlx::Error> {
    sqlx::query_as::<_, User>(
        r#"
        INSERT INTO users (id, email, idp_provider, idp_subject, display_name, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
        ON CONFLICT (idp_provider, idp_subject)
        DO UPDATE SET
            email = EXCLUDED.email,
            display_name = COALESCE(EXCLUDED.display_name, users.display_name),
            updated_at = NOW()
        RETURNING *
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(email)
    .bind(idp_provider)
    .bind(idp_subject)
    .bind(display_name)
    .fetch_one(pool)
    .await
}

pub async fn get_user_by_id(pool: &PgPool, user_id: Uuid) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
}

pub async fn create_room(
    pool: &PgPool,
    name: &str,
    namespace_prefix: &str,
    visibility: super::RoomVisibility,
    scopes: &[RoomScope],
    org: Option<&str>,
    created_by: Uuid,
) -> Result<Room, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let mut room = sqlx::query_as::<_, Room>(
        r#"
        INSERT INTO rooms (id, name, namespace_prefix, visibility, org, created_by, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
        RETURNING *
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(namespace_prefix)
    .bind(visibility)
    .bind(org)
    .bind(created_by)
    .fetch_one(&mut *tx)
    .await?;

    for (position, scope) in scopes.iter().enumerate() {
        sqlx::query(
            r#"
            INSERT INTO room_scopes (id, room_id, namespace_prefix, access, position)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(room.id)
        .bind(&scope.namespace_prefix)
        .bind(scope.access)
        .bind(position as i32)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    room.scopes = scopes.to_vec();
    Ok(room)
}

/// Fill `scopes` for each room with one query.
async fn attach_scopes(pool: &PgPool, rooms: &mut [Room]) -> Result<(), sqlx::Error> {
    if rooms.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = rooms.iter().map(|r| r.id).collect();
    let rows: Vec<(Uuid, String, ScopeAccess)> = sqlx::query_as(
        "SELECT room_id, namespace_prefix, access FROM room_scopes WHERE room_id = ANY($1) ORDER BY position",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    for (room_id, namespace_prefix, access) in rows {
        if let Some(room) = rooms.iter_mut().find(|r| r.id == room_id) {
            room.scopes.push(RoomScope {
                namespace_prefix,
                access,
            });
        }
    }
    Ok(())
}

async fn with_scopes(pool: &PgPool, room: Option<Room>) -> Result<Option<Room>, sqlx::Error> {
    let mut rooms: Vec<Room> = room.into_iter().collect();
    attach_scopes(pool, &mut rooms).await?;
    Ok(rooms.pop())
}

pub async fn get_room_by_id(pool: &PgPool, room_id: Uuid) -> Result<Option<Room>, sqlx::Error> {
    let room = sqlx::query_as::<_, Room>("SELECT * FROM rooms WHERE id = $1")
        .bind(room_id)
        .fetch_optional(pool)
        .await?;
    with_scopes(pool, room).await
}

/// Room names are unique per org; `org` None is the default org.
pub async fn get_room_by_name(
    pool: &PgPool,
    name: &str,
    org: Option<&str>,
) -> Result<Option<Room>, sqlx::Error> {
    let room = sqlx::query_as::<_, Room>(
        "SELECT * FROM rooms WHERE name = $1 AND org IS NOT DISTINCT FROM $2",
    )
    .bind(name)
    .bind(org)
    .fetch_optional(pool)
    .await?;
    with_scopes(pool, room).await
}

/// List rooms, optionally only one org's: `Some(None)` is the default org
/// (stored as NULL), `Some(Some(name))` another one.
pub async fn list_rooms(
    pool: &PgPool,
    limit: i64,
    offset: i64,
    org: Option<Option<&str>>,
) -> Result<Vec<Room>, sqlx::Error> {
    let mut rooms = match org {
        None => {
            sqlx::query_as::<_, Room>("SELECT * FROM rooms ORDER BY name LIMIT $1 OFFSET $2")
                .bind(limit)
                .bind(offset)
                .fetch_all(pool)
                .await?
        }
        Some(org) => {
            sqlx::query_as::<_, Room>(
                "SELECT * FROM rooms WHERE org IS NOT DISTINCT FROM $3 ORDER BY name LIMIT $1 OFFSET $2",
            )
            .bind(limit)
            .bind(offset)
            .bind(org)
            .fetch_all(pool)
            .await?
        }
    };
    attach_scopes(pool, &mut rooms).await?;
    Ok(rooms)
}

pub async fn add_room_member(
    pool: &PgPool,
    room_id: Uuid,
    user_id: Uuid,
    role: MemberRole,
) -> Result<RoomMember, sqlx::Error> {
    sqlx::query_as::<_, RoomMember>(
        r#"
        INSERT INTO room_members (id, room_id, user_id, role, added_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (room_id, user_id)
        DO UPDATE SET role = EXCLUDED.role
        RETURNING *
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(room_id)
    .bind(user_id)
    .bind(role)
    .fetch_one(pool)
    .await
}

pub async fn get_member_role(
    pool: &PgPool,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<Option<MemberRole>, sqlx::Error> {
    let row: Option<(MemberRole,)> =
        sqlx::query_as("SELECT role FROM room_members WHERE room_id = $1 AND user_id = $2")
            .bind(room_id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|r| r.0))
}

pub async fn list_room_members(
    pool: &PgPool,
    room_id: Uuid,
) -> Result<Vec<RoomMember>, sqlx::Error> {
    sqlx::query_as::<_, RoomMember>(
        "SELECT * FROM room_members WHERE room_id = $1 ORDER BY added_at",
    )
    .bind(room_id)
    .fetch_all(pool)
    .await
}

pub async fn remove_room_member(
    pool: &PgPool,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("DELETE FROM room_members WHERE room_id = $1 AND user_id = $2")
        .bind(room_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn create_invite(
    pool: &PgPool,
    room_id: Uuid,
    code: &str,
    created_by: Uuid,
    max_uses: Option<i32>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<RoomInvite, sqlx::Error> {
    sqlx::query_as::<_, RoomInvite>(
        r#"
        INSERT INTO room_invites (id, room_id, code, created_by, max_uses, expires_at, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW())
        RETURNING *
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(room_id)
    .bind(code)
    .bind(created_by)
    .bind(max_uses)
    .bind(expires_at)
    .fetch_one(pool)
    .await
}

pub async fn get_invite_by_code(
    pool: &PgPool,
    code: &str,
) -> Result<Option<RoomInvite>, sqlx::Error> {
    sqlx::query_as::<_, RoomInvite>("SELECT * FROM room_invites WHERE code = $1")
        .bind(code)
        .fetch_optional(pool)
        .await
}

/// Atomically redeem an invite: check membership, add member, and increment
/// the invite use count in a single transaction. Returns `true` if the user
/// was newly added, `false` if they were already a member.
pub async fn redeem_invite_atomic(
    pool: &PgPool,
    invite_id: Uuid,
    max_uses: Option<i32>,
    room_id: Uuid,
    user_id: Uuid,
    role: MemberRole,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;

    // Lock the invite row to prevent concurrent redemptions
    let current_use_count: (i32,) =
        sqlx::query_as("SELECT use_count FROM room_invites WHERE id = $1 FOR UPDATE")
            .bind(invite_id)
            .fetch_one(&mut *tx)
            .await?;

    // Re-check max uses under the lock
    if let Some(max) = max_uses {
        if current_use_count.0 >= max {
            tx.rollback().await?;
            return Ok(false);
        }
    }

    // Check if already a member
    let existing: Option<(MemberRole,)> =
        sqlx::query_as("SELECT role FROM room_members WHERE room_id = $1 AND user_id = $2")
            .bind(room_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

    if existing.is_some() {
        tx.commit().await?;
        return Ok(false);
    }

    // Add member
    sqlx::query(
        r#"
        INSERT INTO room_members (id, room_id, user_id, role, added_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (room_id, user_id) DO NOTHING
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(room_id)
    .bind(user_id)
    .bind(role)
    .execute(&mut *tx)
    .await?;

    // Increment use count
    sqlx::query("UPDATE room_invites SET use_count = use_count + 1 WHERE id = $1")
        .bind(invite_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(true)
}

pub async fn list_orgs(pool: &PgPool) -> Result<Vec<super::Org>, sqlx::Error> {
    sqlx::query_as::<_, super::Org>("SELECT * FROM orgs ORDER BY name")
        .fetch_all(pool)
        .await
}

pub async fn get_org(pool: &PgPool, name: &str) -> Result<Option<super::Org>, sqlx::Error> {
    sqlx::query_as::<_, super::Org>("SELECT * FROM orgs WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
}

pub async fn create_org(pool: &PgPool, name: &str) -> Result<super::Org, sqlx::Error> {
    sqlx::query_as::<_, super::Org>(
        "INSERT INTO orgs (name, created_at) VALUES ($1, NOW()) RETURNING *",
    )
    .bind(name)
    .fetch_one(pool)
    .await
}

/// Rooms `user` created, and rooms in total, for the room quotas.
pub async fn count_rooms(pool: &PgPool, user: Uuid) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as("SELECT COUNT(*) FILTER (WHERE created_by = $1), COUNT(*) FROM rooms")
        .bind(user)
        .fetch_one(pool)
        .await
}
