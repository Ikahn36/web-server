use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Router,
    extract::{Form, Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_login::{AuthManagerLayerBuilder, AuthSession, AuthUser, AuthnBackend, UserId};
use minijinja::{Environment, context};
use password_auth::{generate_hash, verify_password};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqlitePool};
use tower_sessions::{MemoryStore, SessionManagerLayer};

// ---------------------------------------------------------------------------
// User model + AuthUser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, FromRow)]
struct User {
    id: i64,
    username: String,
    password_hash: String,
}

impl AuthUser for User {
    type Id = i64;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn session_auth_hash(&self) -> &[u8] {
        self.password_hash.as_bytes()
    }
}

// Serializable snapshot passed to templates so the hash is never exposed.
#[derive(Serialize)]
struct CurrentUser {
    id: i64,
    username: String,
}

impl From<&User> for CurrentUser {
    fn from(u: &User) -> Self {
        CurrentUser { id: u.id, username: u.username.clone() }
    }
}

// ---------------------------------------------------------------------------
// Auth backend
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Backend {
    pool: SqlitePool,
}

#[derive(Clone, Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

#[async_trait::async_trait]
impl AuthnBackend for Backend {
    type User = User;
    type Credentials = Credentials;
    type Error = sqlx::Error;

    async fn authenticate(
        &self,
        creds: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        let Some(user) = sqlx::query_as::<_, User>(
            "SELECT id, username, password_hash FROM user WHERE username = ?",
        )
        .bind(&creds.username)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        // Run argon2 verification off the async runtime thread.
        let hash = user.password_hash.clone();
        let password = creds.password;
        let ok = tokio::task::spawn_blocking(move || verify_password(password, &hash).is_ok())
            .await
            .unwrap_or(false);

        Ok(if ok { Some(user) } else { None })
    }

    async fn get_user(&self, user_id: &UserId<Self>) -> Result<Option<Self::User>, Self::Error> {
        sqlx::query_as::<_, User>(
            "SELECT id, username, password_hash FROM user WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
    }
}

// ---------------------------------------------------------------------------
// Bookmark model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct Bookmark {
    id: i64,
    url: String,
    title: String,
    tags: Vec<String>,
    user_id: i64,
    owner_name: String,
}

#[derive(Debug, Deserialize)]
struct CreateBookmarkForm {
    url: String,
    title: String,
    tags: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateBookmarkForm {
    url: String,
    title: String,
    tags: Option<String>,
}

// Outcome of a mutating operation that may fail due to missing or foreign row.
enum MutResult {
    Done,
    NotFound,
    Forbidden,
}

// ---------------------------------------------------------------------------
// Data layer (Model)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Model {
    pool: SqlitePool,
}

impl Model {
    // --- Users ---

    async fn create_user(&self, username: String, password: String) -> sqlx::Result<Option<i64>> {
        let hash = tokio::task::spawn_blocking(move || generate_hash(password))
            .await
            .unwrap();

        sqlx::query_scalar::<_, i64>(
            "INSERT OR IGNORE INTO user (username, password_hash) VALUES (?, ?) RETURNING id",
        )
        .bind(username)
        .bind(hash)
        .fetch_optional(&self.pool)
        .await
    }

    // --- Bookmarks ---

    async fn get_all_bookmarks(&self) -> sqlx::Result<Vec<Bookmark>> {
        let rows = sqlx::query_as::<_, (i64, String, String, i64, String)>(
            "SELECT b.id, b.url, b.title, b.user_id, u.username
             FROM bookmark b JOIN user u ON b.user_id = u.id
             ORDER BY b.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
        let tags_by_id = self.tags_for_bookmarks(&ids).await?;

        Ok(rows
            .into_iter()
            .map(|(id, url, title, user_id, owner_name)| Bookmark {
                id,
                url,
                title,
                tags: tags_by_id.get(&id).cloned().unwrap_or_default(),
                user_id,
                owner_name,
            })
            .collect())
    }

    async fn get_bookmark_by_id(&self, id: i64) -> sqlx::Result<Option<Bookmark>> {
        let Some((id, url, title, user_id, owner_name)) =
            sqlx::query_as::<_, (i64, String, String, i64, String)>(
                "SELECT b.id, b.url, b.title, b.user_id, u.username
                 FROM bookmark b JOIN user u ON b.user_id = u.id
                 WHERE b.id = ?",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };

        let tags = sqlx::query_scalar::<_, String>(
            "SELECT tag.name FROM tag
             JOIN bookmark_tag bt ON tag.id = bt.tag_id
             WHERE bt.bookmark_id = ?",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;

        Ok(Some(Bookmark { id, url, title, tags, user_id, owner_name }))
    }

    async fn create_bookmark(
        &self,
        url: String,
        title: String,
        tags: Vec<String>,
        user_id: i64,
    ) -> sqlx::Result<i64> {
        let mut tx = self.pool.begin().await?;

        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO bookmark (url, title, user_id) VALUES (?, ?, ?) RETURNING id",
        )
        .bind(&url)
        .bind(&title)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        Self::upsert_tags_and_links(&mut tx, id, &tags).await?;

        tx.commit().await?;
        Ok(id)
    }

    async fn update_bookmark(
        &self,
        id: i64,
        url: String,
        title: String,
        tags: Vec<String>,
        caller_id: i64,
    ) -> sqlx::Result<MutResult> {
        let mut tx = self.pool.begin().await?;

        let owner: Option<i64> =
            sqlx::query_scalar("SELECT user_id FROM bookmark WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;

        match owner {
            None => {
                tx.rollback().await?;
                return Ok(MutResult::NotFound);
            }
            Some(oid) if oid != caller_id => {
                tx.rollback().await?;
                return Ok(MutResult::Forbidden);
            }
            _ => {}
        }

        sqlx::query("UPDATE bookmark SET url = ?, title = ? WHERE id = ?")
            .bind(&url)
            .bind(&title)
            .bind(id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM bookmark_tag WHERE bookmark_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        Self::upsert_tags_and_links(&mut tx, id, &tags).await?;

        tx.commit().await?;
        Ok(MutResult::Done)
    }

    async fn delete_bookmark(&self, id: i64, caller_id: i64) -> sqlx::Result<MutResult> {
        let owner: Option<i64> =
            sqlx::query_scalar("SELECT user_id FROM bookmark WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;

        match owner {
            None => return Ok(MutResult::NotFound),
            Some(oid) if oid != caller_id => return Ok(MutResult::Forbidden),
            _ => {}
        }

        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM bookmark_tag WHERE bookmark_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM bookmark WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(MutResult::Done)
    }

    // Shared helper: upsert tags then insert bookmark_tag links.
    async fn upsert_tags_and_links(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        bookmark_id: i64,
        tags: &[String],
    ) -> sqlx::Result<()> {
        if tags.is_empty() {
            return Ok(());
        }

        let ph = vec!["(?)"; tags.len()].join(", ");
        let q = format!("INSERT OR IGNORE INTO tag (name) VALUES {ph}");
        let q = tags.iter().fold(sqlx::query(&q), |q, t| q.bind(t));
        q.execute(&mut **tx).await?;

        let ph = vec!["?"; tags.len()].join(", ");
        let q = format!(
            "INSERT INTO bookmark_tag (bookmark_id, tag_id)
             SELECT ?, id FROM tag WHERE name IN ({ph})"
        );
        let mut q = sqlx::query(&q).bind(bookmark_id);
        for t in tags {
            q = q.bind(t);
        }
        q.execute(&mut **tx).await?;

        Ok(())
    }

    // Bulk-fetch tags grouped by bookmark id.
    async fn tags_for_bookmarks(
        &self,
        ids: &[i64],
    ) -> sqlx::Result<HashMap<i64, Vec<String>>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }

        let links = sqlx::query_as::<_, (i64, i64)>(
            "SELECT bookmark_id, tag_id FROM bookmark_tag",
        )
        .fetch_all(&self.pool)
        .await?;

        let tag_names: HashMap<i64, String> =
            sqlx::query_as::<_, (i64, String)>("SELECT id, name FROM tag")
                .fetch_all(&self.pool)
                .await?
                .into_iter()
                .collect();

        let mut result: HashMap<i64, Vec<String>> = HashMap::new();
        for (bid, tid) in links {
            if ids.contains(&bid) {
                if let Some(name) = tag_names.get(&tid) {
                    result.entry(bid).or_default().push(name.clone());
                }
            }
        }
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AppState {
    model: Model,
    templates: Arc<Environment<'static>>,
}

// ---------------------------------------------------------------------------
// Template helpers
// ---------------------------------------------------------------------------

fn build_templates() -> Environment<'static> {
    let mut env = Environment::new();
    env.add_template("base.html", include_str!("../templates/base.html")).unwrap();
    env.add_template("list.html", include_str!("../templates/list.html")).unwrap();
    env.add_template("detail.html", include_str!("../templates/detail.html")).unwrap();
    env.add_template("new.html", include_str!("../templates/new.html")).unwrap();
    env.add_template("edit.html", include_str!("../templates/edit.html")).unwrap();
    env.add_template("404.html", include_str!("../templates/404.html")).unwrap();
    env.add_template("login.html", include_str!("../templates/login.html")).unwrap();
    env.add_template("register.html", include_str!("../templates/register.html")).unwrap();
    env
}

fn render(env: &Environment, name: &str, ctx: minijinja::Value) -> Response {
    match env.get_template(name).and_then(|t| t.render(ctx)) {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            eprintln!("template error: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, Html("template error".to_string())).into_response()
        }
    }
}

fn db_error() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Html("database error".to_string())).into_response()
}

/// Extract an `Option<CurrentUser>` from the auth session for template context.
fn ctx_user(session: &AuthSession<Backend>) -> Option<CurrentUser> {
    session.user.as_ref().map(CurrentUser::from)
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

async fn login_form(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
) -> Response {
    if auth_session.user.is_some() {
        return Redirect::to("/bookmarks").into_response();
    }
    render(&state.templates, "login.html", context! {})
}

async fn login(
    mut auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Form(creds): Form<Credentials>,
) -> Response {
    match auth_session.authenticate(creds).await {
        Ok(Some(user)) => {
            if auth_session.login(&user).await.is_err() {
                return db_error();
            }
            Redirect::to("/bookmarks").into_response()
        }
        Ok(None) => render(
            &state.templates,
            "login.html",
            context! { error => "Invalid username or password" },
        ),
        Err(_) => db_error(),
    }
}

async fn logout(mut auth_session: AuthSession<Backend>) -> Response {
    let _ = auth_session.logout().await;
    Redirect::to("/login").into_response()
}

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
}

async fn register_form(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
) -> Response {
    if auth_session.user.is_some() {
        return Redirect::to("/bookmarks").into_response();
    }
    render(&state.templates, "register.html", context! {})
}

async fn register(
    mut auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Form(form): Form<RegisterForm>,
) -> Response {
    if form.password.len() < 8 {
        return render(
            &state.templates,
            "register.html",
            context! { error => "Password must be at least 8 characters" },
        );
    }

    match state.model.create_user(form.username, form.password).await {
        Ok(Some(id)) => {
            // Auto-login the newly created user.
            if let Ok(Some(user)) = sqlx::query_as::<_, User>(
                "SELECT id, username, password_hash FROM user WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(&state.model.pool)
            .await
            {
                let _ = auth_session.login(&user).await;
            }
            Redirect::to("/bookmarks").into_response()
        }
        Ok(None) => render(
            &state.templates,
            "register.html",
            context! { error => "Username already taken" },
        ),
        Err(_) => db_error(),
    }
}

// ---------------------------------------------------------------------------
// Bookmark handlers
// ---------------------------------------------------------------------------

/// GET /bookmarks -- public
async fn list_bookmarks(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
) -> Response {
    let current_user = ctx_user(&auth_session);
    match state.model.get_all_bookmarks().await {
        Ok(bookmarks) => render(&state.templates, "list.html", context! { bookmarks, current_user }),
        Err(_) => db_error(),
    }
}

/// GET /bookmarks/new -- requires login
async fn new_bookmark_form(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
) -> Response {
    if auth_session.user.is_none() {
        return Redirect::to("/login").into_response();
    }
    let current_user = ctx_user(&auth_session);
    render(&state.templates, "new.html", context! { current_user })
}

/// GET /bookmarks/:id -- public
async fn get_bookmark(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Response {
    let current_user = ctx_user(&auth_session);
    match state.model.get_bookmark_by_id(id).await {
        Err(_) => db_error(),
        Ok(Some(bm)) => render(
            &state.templates,
            "detail.html",
            context! { bookmark => bm, current_user },
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            render(&state.templates, "404.html", context! {}),
        )
            .into_response(),
    }
}

/// POST /bookmarks -- requires login
async fn create_bookmark(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Form(form): Form<CreateBookmarkForm>,
) -> Response {
    let Some(user) = auth_session.user else {
        return Redirect::to("/login").into_response();
    };

    let tags = parse_tags(form.tags);
    match state.model.create_bookmark(form.url, form.title, tags, user.id).await {
        Ok(id) => Redirect::to(&format!("/bookmarks/{id}")).into_response(),
        Err(_) => db_error(),
    }
}

/// GET /bookmarks/:id/edit -- requires login + ownership
async fn edit_bookmark_form(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Response {
    let Some(user) = auth_session.user else {
        return Redirect::to("/login").into_response();
    };

    match state.model.get_bookmark_by_id(id).await {
        Err(_) => db_error(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            render(&state.templates, "404.html", context! {}),
        )
            .into_response(),
        Ok(Some(bm)) => {
            if bm.user_id != user.id {
                return (StatusCode::FORBIDDEN, Html("You do not own this bookmark."))
                    .into_response();
            }
            let tags = bm.tags.join(", ");
            let current_user = CurrentUser::from(&user);
            render(&state.templates, "edit.html", context! { bookmark => bm, tags, current_user })
        }
    }
}

/// POST /bookmarks/:id/edit -- requires login + ownership
async fn update_bookmark(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<UpdateBookmarkForm>,
) -> Response {
    let Some(user) = auth_session.user else {
        return Redirect::to("/login").into_response();
    };

    let tags = parse_tags(form.tags);
    match state.model.update_bookmark(id, form.url, form.title, tags, user.id).await {
        Err(_) => db_error(),
        Ok(MutResult::Done) => Redirect::to(&format!("/bookmarks/{id}")).into_response(),
        Ok(MutResult::NotFound) => (StatusCode::NOT_FOUND, Html("Bookmark not found.")).into_response(),
        Ok(MutResult::Forbidden) => (StatusCode::FORBIDDEN, Html("You do not own this bookmark.")).into_response(),
    }
}

/// GET /bookmarks/:id/delete -- requires login + ownership
async fn delete_bookmark(
    auth_session: AuthSession<Backend>,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Response {
    let Some(user) = auth_session.user else {
        return Redirect::to("/login").into_response();
    };

    match state.model.delete_bookmark(id, user.id).await {
        Err(_) => db_error(),
        Ok(MutResult::Done) => Redirect::to("/bookmarks").into_response(),
        Ok(MutResult::NotFound) => (StatusCode::NOT_FOUND, Html("Bookmark not found.")).into_response(),
        Ok(MutResult::Forbidden) => (StatusCode::FORBIDDEN, Html("You do not own this bookmark.")).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

fn parse_tags(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

fn build_router(state: AppState, pool: SqlitePool) -> Router {
    let session_store = MemoryStore::default();
    // with_secure(false) allows the session cookie over plain HTTP (localhost).
    let session_layer = SessionManagerLayer::new(session_store).with_secure(false);

    let backend = Backend { pool };
    let auth_layer = AuthManagerLayerBuilder::new(backend, session_layer).build();

    // NOTE: /bookmarks/new must come before /bookmarks/{id}.
    Router::new()
        .route("/", get(|| async { Redirect::to("/bookmarks") }))
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/register", get(register_form).post(register))
        .route("/bookmarks", get(list_bookmarks).post(create_bookmark))
        .route("/bookmarks/new", get(new_bookmark_form))
        .route("/bookmarks/{id}/edit", get(edit_bookmark_form).post(update_bookmark))
        .route("/bookmarks/{id}/delete", get(delete_bookmark))
        .route("/bookmarks/{id}", get(get_bookmark))
        .layer(auth_layer)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    let pool = SqlitePool::connect("sqlite:bookmarks.db?mode=rwc")
        .await
        .expect("Cannot connect to the database");

    sqlx::raw_sql(include_str!("../schema.sql"))
        .execute(&pool)
        .await
        .expect("Cannot apply schema");

    let state = AppState {
        model: Model { pool: pool.clone() },
        templates: Arc::new(build_templates()),
    };

    let app = build_router(state, pool);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080")
        .await
        .expect("failed to bind port 8080");

    println!("Open http://127.0.0.1:8080/bookmarks in your browser");
    axum::serve(listener, app).await.expect("server error");
}
