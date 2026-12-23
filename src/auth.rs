//! 管理者認証・パスワードハッシュ (`argon2`)・署名付き Cookie (`tower-cookies`) モジュール。
//!
//! ## Web セキュリティの基本設計
//! 1. **パスワードは生で保存しない**: Argon2id でランダムソルト付きハッシュにして保存・検証する。
//! 2. **Cookie 改ざん防止**: `tower-cookies` の `SignedCookies` を使い、サーバー秘密鍵で HMAC 署名する。
//!    クライアントが Cookie の文字を 1 文字でも書き換えると署名検証に失敗して無効化される。
//! 3. **Cookie 属性**: `HttpOnly`（JS から盗めない）、`SameSite=Lax`、`Secure`（HTTPS 通信時のみ送信）を付与。
//! 4. **CSRF 対策**: 署名付きセッション内にランダムな `csrf_token` を持たせ、すべての変更系 POST フォームで照合する。

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::Path,
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::phc::PasswordHash,
};
use axum::{
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_cookies::{
    Cookie, Cookies, Key,
    cookie::{SameSite, time::Duration},
};

use crate::{
    AppState,
    content::write_atomic,
    render::{LayoutPage, escape_html, render_layout, render_message_page},
};

/// Cookie 名とセッション有効期限（7 日間）。
const SESSION_COOKIE_NAME: &str = "iswt_session";
const SESSION_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// ログイン総当たり対策の制限値（10 回連続失敗で 60 秒間ロック）。
const MAX_LOGIN_FAILURES: u32 = 10;
const LOCKOUT_SECS: u64 = 60;
const MAX_TRACKED_IPS: usize = 1024;

/// `data/admin.json` に保存する管理者設定ファイル形式（`.gitignore` の `/data` により Git 管理外）。
#[derive(Serialize, Deserialize)]
pub struct AdminFileConfig {
    pub password_hash: String,
    pub cookie_secret_hex: String,
}

/// 認証設定一式（`AppState` 内に保持して全ハンドラから共有する）。
pub struct AuthState {
    /// Argon2id ハッシュ済みパスワード（未設定時はログイン不可）。
    pub password_hash: Option<String>,
    /// `SignedCookies` が署名・検証に使う 64 バイト秘密鍵。
    pub cookie_key: Key,
    /// `Set-Cookie` に `Secure` 属性を付けるか（本番 HTTPS では必須 true、非 HTTPS テスト時のみ環境変数で false 可）。
    pub cookie_secure: bool,
    /// ログイン失敗回数を記録する簡易レートリミッタ（`Mutex` でマルチスレッド競合を防ぐ）。
    limiter: Mutex<HashMap<String, FailRecord>>,
}

struct FailRecord {
    failures: u32,
    locked_until: Option<Instant>,
}

/// ログイン中の管理者セッション情報（Cookie 署名検証後に復元される）。
#[derive(Clone, Debug)]
pub struct AdminSession {
    pub csrf_token: String,
}

impl AuthState {
    /// 環境変数または設定ファイル (`data/admin.json`) から認証設定を読み込む。
    pub fn load_from_env(admin_config_path: &Path) -> Self {
        let file_cfg = fs::read_to_string(admin_config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AdminFileConfig>(&raw).ok());

        // パスワードハッシュの優先順位:
        // 1. `ISWT_ADMIN_PASSWORD_HASH` (本番推奨)
        // 2. `ISWT_ADMIN_PASSWORD` (平文環境変数 → 起動時にハッシュ化、開発/テスト向け)
        // 3. `data/admin.json` (`cargo run -- setup` で生成)
        let password_hash = std::env::var("ISWT_ADMIN_PASSWORD_HASH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("ISWT_ADMIN_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .map(|pw| hash_password(&pw).expect("failed to hash ISWT_ADMIN_PASSWORD"))
            })
            .or_else(|| file_cfg.as_ref().map(|c| c.password_hash.clone()));

        // Cookie 署名鍵の優先順位:
        // 1. `ISWT_COOKIE_SECRET` (64 バイト = 128 文字の hex)
        // 2. `data/admin.json` の `cookie_secret_hex`
        // 3. ランダム生成（再起動すると既存セッションは無効になる）
        let cookie_key = std::env::var("ISWT_COOKIE_SECRET")
            .ok()
            .and_then(|h| parse_cookie_key_hex(&h))
            .or_else(|| {
                file_cfg
                    .as_ref()
                    .and_then(|c| parse_cookie_key_hex(&c.cookie_secret_hex))
            })
            .unwrap_or_else(Key::generate);

        // `HANDOFF.md` 準拠で既定は `Secure = true`。
        // ローカル LAN の平文 HTTP 等で確認したい時だけ `ISWT_COOKIE_SECURE=false` を指定できる。
        let cookie_secure = std::env::var("ISWT_COOKIE_SECURE")
            .ok()
            .map(|v| !matches!(v.as_str(), "0" | "false" | "FALSE"))
            .unwrap_or(true);

        Self::new(password_hash, cookie_key, cookie_secure)
    }

    pub fn new(password_hash: Option<String>, cookie_key: Key, cookie_secure: bool) -> Self {
        Self {
            password_hash,
            cookie_key,
            cookie_secure,
            limiter: Mutex::new(HashMap::new()),
        }
    }
}

/// 16 進数文字列（128 文字 = 64 バイト）から `tower_cookies::Key` を復元する。
pub fn parse_cookie_key_hex(hex_str: &str) -> Option<Key> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    if bytes.len() < 64 {
        return None;
    }
    Key::try_from(bytes.as_slice()).ok()
}

/// 平文パスワードをランダムソルト付きの Argon2id PHC 文字列 (`$argon2id$...`) へハッシュ化する。
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let hash = Argon2::default().hash_password(password.as_bytes())?;
    Ok(hash.to_string())
}

/// 入力パスワードが保存済み Argon2 ハッシュと一致するか定数時間で検証する。
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// 暗号学的に安全なランダム 16 バイトを 16 進数（32 文字）で生成する。
fn generate_random_hex_16() -> String {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS random source failed");
    hex::encode(buf)
}

/// タイミング攻撃を防ぐための定数時間バイト列比較。
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// リクエストの署名付き Cookie を検証し、有効な管理者セッションなら `Some(AdminSession)` を返す。
pub fn current_session(state: &AppState, cookies: &Cookies) -> Option<AdminSession> {
    // 管理者パスワード自体が未設定の環境では、もし古い Cookie が残っていても認証を通さない。
    state.auth.password_hash.as_ref()?;

    let cookie = cookies.signed(&state.auth.cookie_key).get(SESSION_COOKIE_NAME)?;
    let val = cookie.value();
    // 形式: "admin:<発行UNIX秒>:<32文字CSRFトークン>"
    let mut parts = val.splitn(3, ':');
    let role = parts.next()?;
    let issued_str = parts.next()?;
    let csrf_token = parts.next()?;

    if role != "admin" || csrf_token.len() < 16 {
        return None;
    }
    let issued_at: u64 = issued_str.parse().ok()?;
    let now = unix_now_secs();
    // 期限切れ（7 日超過）や不自然な未来時刻（60 秒超の時計ズレ）を弾く。
    if issued_at > now + 60 || now.saturating_sub(issued_at) > SESSION_MAX_AGE_SECS {
        return None;
    }

    Some(AdminSession {
        csrf_token: csrf_token.to_string(),
    })
}

/// ログイン必須処理の冒頭で呼び出し、未認証ならログイン画面への `Redirect` を返すガード用ヘルパー。
/// 戻り値 `Result<AdminSession, Redirect>` により、`match require_admin(...)` で即早期リターンできる。
pub fn require_admin(state: &AppState, cookies: &Cookies) -> Result<AdminSession, Redirect> {
    current_session(state, cookies).ok_or_else(|| Redirect::to("/_admin/login"))
}

/// POST フォーム送信時の CSRF トークンを検証する。
pub fn verify_csrf(session: &AdminSession, submitted: &str) -> bool {
    constant_time_eq(session.csrf_token.as_bytes(), submitted.as_bytes())
}

/// `data/admin.json` を対話的または標準入力から初期生成する（`cargo run -- setup` 用）。
pub fn run_cli_setup(admin_config_path: &Path) -> Result<(), String> {
    let password = read_password_from_stdin("管理者パスワードを入力して Enter: ")?;
    if password.len() < 8 {
        return Err("パスワードは 8 文字以上にしてね。".to_string());
    }

    let password_hash = hash_password(&password).map_err(|e| format!("ハッシュ化失敗: {e}"))?;
    let key = Key::generate();
    let cookie_secret_hex = hex::encode(key.master());
    let cfg = AdminFileConfig {
        password_hash,
        cookie_secret_hex,
    };
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| format!("JSON 生成失敗: {e}"))?;

    write_atomic(admin_config_path, json.as_bytes())
        .map_err(|e| format!("設定ファイル書き込み失敗: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(admin_config_path, perms)
            .map_err(|e| format!("パーミッション設定失敗: {e}"))?;
    }

    println!(
        "管理者設定を {} に保存したよ（パーミッション 0600）。",
        admin_config_path.display()
    );
    Ok(())
}

/// パスワードの Argon2id ハッシュだけを標準出力へ出す（`cargo run -- hash-password` 用）。
pub fn run_cli_hash_password() -> Result<(), String> {
    let password = read_password_from_stdin("ハッシュ化するパスワードを入力して Enter: ")?;
    if password.is_empty() {
        return Err("空のパスワードはハッシュ化できないよ。".to_string());
    }
    let hash = hash_password(&password).map_err(|e| format!("ハッシュ化失敗: {e}"))?;
    println!("{hash}");
    Ok(())
}

fn read_password_from_stdin(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("標準入力の読み取り失敗: {e}"))?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

// ------------------------------------------------------------------
// HTTP ハンドラ（ログイン・ログアウト）
// ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    password: String,
    next: Option<String>,
}

#[derive(Deserialize)]
pub struct LogoutForm {
    csrf_token: String,
}

/// オープンリダイレクト対策：同一サイト内の相対パス（`/` 始まり、かつ `//` や `\` を含まない）のみ許可。
fn sanitize_next_url(raw: Option<&str>) -> String {
    match raw {
        Some(s) if s.starts_with('/') && !s.starts_with("//") && !s.contains('\\') => {
            s.to_string()
        }
        _ => "/".to_string(),
    }
}

fn client_key_from_headers(headers: &HeaderMap) -> String {
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

fn is_rate_limited(auth: &AuthState, key: &str) -> bool {
    let mut map = auth.limiter.lock().expect("limiter mutex poisoned");
    if let Some(rec) = map.get_mut(key)
        && let Some(until) = rec.locked_until
    {
        if Instant::now() < until {
            return true;
        }
        rec.failures = 0;
        rec.locked_until = None;
    }
    false
}

fn record_login_failure(auth: &AuthState, key: &str) {
    let mut map = auth.limiter.lock().expect("limiter mutex poisoned");
    if map.len() >= MAX_TRACKED_IPS && !map.contains_key(key) {
        map.clear();
    }
    let rec = map.entry(key.to_string()).or_insert(FailRecord {
        failures: 0,
        locked_until: None,
    });
    rec.failures += 1;
    if rec.failures >= MAX_LOGIN_FAILURES {
        rec.locked_until = Some(Instant::now() + std::time::Duration::from_secs(LOCKOUT_SECS));
    }
}

fn clear_login_failures(auth: &AuthState, key: &str) {
    let mut map = auth.limiter.lock().expect("limiter mutex poisoned");
    map.remove(key);
}

fn render_login_html(
    state: &AppState,
    status: StatusCode,
    next_url: &str,
    error_msg: Option<&str>,
) -> Response {
    let mut body = String::from("<div class='entry'>\n<h2>管理者ログイン</h2>\n");
    if state.auth.password_hash.is_none() {
        body.push_str(
            "<div class='notice error'>管理者パスワードが未設定です。サーバー側で <code>cargo run -- setup</code> を実行するか、環境変数 <code>ISWT_ADMIN_PASSWORD_HASH</code> を設定してください。</div>\n</div>\n",
        );
        return render_layout(
            state,
            LayoutPage {
                page_title: "管理者ログイン",
                content_html: &body,
                show_breadcrumbs: true,
                status,
                session: None,
                edit_slug: None,
            },
        );
    }

    if let Some(err) = error_msg {
        body.push_str(&format!(
            "<div class='notice error'>{}</div>\n",
            escape_html(err)
        ));
    }

    body.push_str(&format!(
        "<form class='cms-form' method='post' action='/_admin/login'>\n\
         <input type='hidden' name='next' value='{}'>\n\
         <p><label for='password'>パスワード:</label><br>\n\
         <input id='password' name='password' type='password' size='32' autofocus required></p>\n\
         <p><input type='submit' value='ログイン'></p>\n\
         </form>\n</div>\n",
        escape_html(next_url)
    ));

    render_layout(
        state,
        LayoutPage {
            page_title: "管理者ログイン",
            content_html: &body,
            show_breadcrumbs: true,
            status,
            session: None,
            edit_slug: None,
        },
    )
}

/// `GET /_admin/login` — ログイン画面の表示。すでにログイン済みならトップ等へリダイレクト。
pub async fn show_login(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(query): Query<LoginQuery>,
) -> Response {
    let next_url = sanitize_next_url(query.next.as_deref());
    if current_session(&state, &cookies).is_some() {
        return Redirect::to(&next_url).into_response();
    }
    render_login_html(&state, StatusCode::OK, &next_url, None)
}

/// `POST /_admin/login` — パスワード検証と署名付き Cookie の発行。
pub async fn post_login(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let next_url = sanitize_next_url(form.next.as_deref());
    let Some(stored_hash) = state.auth.password_hash.as_deref() else {
        return render_login_html(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            &next_url,
            Some("管理者パスワードが未設定です。"),
        );
    };

    let client_key = client_key_from_headers(&headers);
    if is_rate_limited(&state.auth, &client_key) {
        return render_login_html(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            &next_url,
            Some("ログイン試行が多すぎます。1分ほど待ってから再試行してください。"),
        );
    }

    if !verify_password(&form.password, stored_hash) {
        record_login_failure(&state.auth, &client_key);
        return render_login_html(
            &state,
            StatusCode::UNAUTHORIZED,
            &next_url,
            Some("パスワードが違います。"),
        );
    }

    clear_login_failures(&state.auth, &client_key);

    // 署名付き Cookie に「役職:発行時刻:ランダムCSRFトークン」を詰める。
    let csrf = generate_random_hex_16();
    let payload = format!("admin:{}:{csrf}", unix_now_secs());
    let mut cookie = Cookie::new(SESSION_COOKIE_NAME, payload);
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_secure(state.auth.cookie_secure);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(Duration::seconds(SESSION_MAX_AGE_SECS as i64));

    cookies.signed(&state.auth.cookie_key).add(cookie);
    Redirect::to(&next_url).into_response()
}

/// `POST /_admin/logout` — CSRF チェック後にセッション Cookie を破棄する。
pub async fn post_logout(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<LogoutForm>,
) -> Response {
    let Some(session) = current_session(&state, &cookies) else {
        return Redirect::to("/").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::FORBIDDEN,
            "CSRF エラー",
            "不正なリクエスト（CSRF トークン不一致）です。",
        );
    }

    let mut removal = Cookie::from(SESSION_COOKIE_NAME);
    removal.set_path("/");
    cookies.remove(removal);

    Redirect::to("/").into_response()
}
