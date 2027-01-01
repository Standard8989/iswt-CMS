//! `iswt-CMS` Web サーバー本体（Phase 1 + Phase 2: 管理者認証・Web 編集・日記・ファイル添付）。
//!
//! ## ファイル構成（機能ごとにモジュール分割）
//! - `auth.rs`: 管理者認証 (`argon2` パスワード検証・`tower-cookies` 署名付き Cookie・CSRF・レート制限)
//! - `content.rs`: Markdown 記事の配信・作成・編集・削除・簡易日記 (`write_atomic` による安全な保存)
//! - `upload.rs`: 画像・添付ファイルのアップロード (`multipart`) と `/data/` 管理
//! - `render.rs`: `pulldown-cmark` 変換・HTML エスケープ・`minijinja` テンプレート描画
//! - `tests.rs`: `cargo test` で走るユニットテスト＆HTTP ルーティング統合テスト
//!
//! ## C/C++ / C# / Bevy 経験者向けの Web サーバー設計メモ
//! - Bevy で `App::new().insert_resource(...).add_systems(...)` と書くのと同じ感覚で、
//!   Axum では `Router::new().route(...).with_state(state)` で URL とハンドラ関数を結びつける。
//! - ハンドラの引数に `State(...)` や `Cookies` や `Form(...)` と書くと、Bevy の `Res<T>` みたいに
//!   Axum が HTTP リクエストから必要な要素を自動抽出（Extract）して渡してくれる。

mod auth;
mod blog;
mod comments;
mod content;
mod counter;
mod render;
mod site;
mod twitter;
mod upload;

#[cfg(test)]
mod tests;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    // `Arc` (Atomic Reference Counted) はスレッド安全な共有スマートポインタ（C++ の `std::shared_ptr` 相当）。
    sync::Arc,
};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderValue, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use tower_cookies::CookieManagerLayer;
use tower_http::services::{ServeDir, ServeFile};

use crate::{
    auth::AuthState,
    comments::{CommentsState, SmtpNotifyConfig},
    counter::CounterState,
    site::{SiteConfigState, SiteLayoutState},
    twitter::{
        TwitterConfigState, TwitterInboxState, TwitterJobQueue, TwitterMemoryState,
        TwitterRuntimeEnv,
    },
};

/// アプリケーション全体で共有する設定・状態。
pub struct AppState {
    pub author: String,
    pub content_dir: PathBuf,
    pub template_path: PathBuf,
    pub styles_dir: PathBuf,
    pub data_dir: PathBuf,
    pub auth: AuthState,
    pub counter: CounterState,
    pub site_config: SiteConfigState,
    pub site_layout: SiteLayoutState,
    pub twitter_env: TwitterRuntimeEnv,
    pub twitter_config: TwitterConfigState,
    pub twitter_inbox: TwitterInboxState,
    pub twitter_memory: TwitterMemoryState,
    pub twitter_jobs: TwitterJobQueue,
    pub comments: CommentsState,
}

#[tokio::main]
async fn main() {
    let admin_config_path = PathBuf::from("data/admin.json");

    // サブコマンド処理（例: `cargo run -- setup` / `cargo run -- hash-password`）
    if let Some(cmd) = std::env::args().nth(1) {
        match cmd.as_str() {
            "setup" => {
                if let Err(err) = auth::run_cli_setup(&admin_config_path) {
                    eprintln!("setup error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            "hash-password" => {
                if let Err(err) = auth::run_cli_hash_password() {
                    eprintln!("hash-password error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            other => {
                eprintln!("Unknown subcommand: {other}");
                eprintln!("Usage: iswt-cms [setup | hash-password]");
                std::process::exit(2);
            }
        }
    }

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);

    let host_str = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let host: IpAddr = host_str
        .parse()
        .unwrap_or_else(|err| panic!("Invalid HOST '{host_str}': {err}"));

    let auth = AuthState::load_from_env(&admin_config_path);
    if auth.password_hash.is_none() {
        eprintln!(
            "注意: 管理者パスワードが未設定です。ログインを使う前に `cargo run -- setup` または `ISWT_ADMIN_PASSWORD_HASH` を設定してね。"
        );
    }
    let counter = CounterState::load(
        PathBuf::from("data/counters.json"),
        PathBuf::from("static/counter"),
        auth.cookie_secure,
    );
    let site_config = SiteConfigState::load(
        PathBuf::from("data/site_config.json"),
        "Standard",
        "Standard's homepage",
    );
    let site_layout = SiteLayoutState::load(PathBuf::from("data/layout_config.json"));
    let twitter_env = TwitterRuntimeEnv::load_from_env();
    let twitter_config = TwitterConfigState::load(PathBuf::from("data/twitter_config.json"), &twitter_env);
    let twitter_inbox = TwitterInboxState::load(PathBuf::from("data/twitter_inbox.json"));
    let twitter_memory = TwitterMemoryState::load(PathBuf::from("data/twitter_memory.json"));
    let twitter_jobs = TwitterJobQueue::new(twitter_env.openkodo_max_concurrency);
    let smtp = SmtpNotifyConfig::load_from_env();
    if !smtp.is_configured() {
        eprintln!(
            "注意: SMTP 通知が未設定です。コメント通知メールを使う場合は SMTP_HOST / SMTP_FROM / SMTP_TO（および SMTP_USER / SMTP_PASS）を設定してね。"
        );
    }
    let comments = CommentsState::load(PathBuf::from("data/comments.json"), smtp);

    let state = Arc::new(AppState {
        author: "standard".to_string(),
        content_dir: PathBuf::from("content"),
        template_path: PathBuf::from("templates/layout.html"),
        styles_dir: PathBuf::from("static/styles"),
        data_dir: PathBuf::from("static/data"),
        auth,
        counter,
        site_config,
        site_layout,
        twitter_env,
        twitter_config,
        twitter_inbox,
        twitter_memory,
        twitter_jobs,
        comments,
    });

    // バックグラウンドで JST 区切り時刻後の未要約ツイートを自動まとめ生成する
    twitter::spawn_background_scheduler(Arc::clone(&state));

    let app = build_app(state);

    let addr = SocketAddr::from((host, port));
    println!("iswt-CMS listening on http://{addr}/");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("server error");
}

/// 共有状態 `AppState` を受け取って Axum の `Router`（URL 振り分け表＋ミドルウェア）を組み立てる。
///
/// 本番サーバーと `#[tokio::test]` の自動テストの両方から共通で呼び出される。
pub fn build_app(state: Arc<AppState>) -> Router {
    // アップロード用サブサービス：`/data/...` 配信時に MIME スニッフィング防止ヘッダを付与する。
    // （`fallback_service` だと親ルーターの `/{*path}` が先に食ってしまうため、`nest_service`＋`merge` で組む）
    let data_router = Router::new()
        .nest_service("/data", ServeDir::new(&state.data_dir))
        .layer(middleware::map_response(add_nosniff_header));

    Router::new()
        // 公開ページ（Phase 1 + 日記一覧 + サイト検索 + 自前アクセスカウンター）
        .route("/", get(content::show_index))
        .route("/search", get(blog::show_search))
        .route("/rss.xml", get(blog::show_rss_feed))
        .route("/feed.xml", get(blog::show_rss_feed))
        .route("/_counter/{name}", get(counter::serve_counter_svg))
        .route("/pagelist", get(content::show_pagelist))
        .route("/pagelist.html", get(content::show_pagelist))
        // 管理者認証（Phase 2）
        .route("/_admin/login", get(auth::show_login).post(auth::post_login))
        .route("/_admin/logout", post(auth::post_logout))
        // ページ作成・編集・削除・日記・ディレクトリ別サイト設定（Phase 2）
        .route("/_admin/new", get(content::show_new_page))
        .route("/_admin/edit", get(content::show_edit_index))
        .route("/_admin/edit/{*path}", get(content::show_edit_page))
        .route("/_admin/save", post(content::post_save_page))
        .route("/_admin/delete", post(content::post_delete_page))
        .route(
            "/_admin/diary",
            get(content::show_diary_form).post(content::post_save_diary),
        )
        .route(
            "/_admin/site",
            get(site::show_site_admin).post(site::post_save_site),
        )
        .route("/_admin/site/delete", post(site::post_delete_site))
        .route("/_admin/site/layout", post(site::post_save_layout))
        // Twitter 日記管理・ブラウザ拡張向け API
        .route(
            "/_admin/twitter",
            get(twitter::show_twitter_admin).post(twitter::post_save_twitter_config),
        )
        .route(
            "/_admin/twitter/generate",
            post(twitter::post_generate_twitter_day),
        )
        .route(
            "/_admin/twitter/import-chunk",
            post(twitter::post_import_twitter_chunk),
        )
        .route(
            "/_admin/twitter/generate-batch",
            post(twitter::post_generate_twitter_batch),
        )
        .route(
            "/_admin/twitter/cancel-all",
            post(twitter::post_cancel_all_twitter_jobs),
        )
        .route(
            "/_admin/twitter/backfill-tags",
            post(twitter::post_backfill_twitter_tags),
        )
        .route(
            "/_admin/twitter/memory",
            post(twitter::post_save_twitter_memory),
        )
        .route(
            "/_admin/twitter/memory/init",
            post(twitter::post_init_twitter_memory),
        )
        // コメント投稿・管理
        .route("/_comments/post", post(comments::post_submit_comment))
        .route("/_admin/comments", get(comments::show_comments_admin))
        .route(
            "/_admin/comments/trip",
            post(comments::post_save_admin_trip),
        )
        .route(
            "/_admin/comments/delete",
            post(comments::post_delete_comment),
        )
        .route(
            "/_admin/comments/spam/approve",
            post(comments::post_approve_blocked_spam),
        )
        .route(
            "/_admin/comments/spam/delete",
            post(comments::post_delete_blocked_spam),
        )
        .route(
            "/_api/twitter/config",
            get(twitter::api_get_twitter_config).options(twitter::options_api_cors),
        )
        .route(
            "/_api/twitter/ingest",
            post(twitter::api_post_twitter_ingest).options(twitter::options_api_cors),
        )
        // ファイル添付・管理（Phase 2：multipart 上限をデフォルト 2MiB から 10MiB 超へ拡張）
        .route("/_admin/files", get(upload::show_files))
        .route(
            "/_admin/files/upload",
            post(upload::post_upload_file)
                .layer(DefaultBodyLimit::max(upload::MAX_UPLOAD_BYTES + 256 * 1024)),
        )
        .route(
            "/_admin/files/upload-json",
            post(upload::post_upload_file_json)
                .layer(DefaultBodyLimit::max(upload::MAX_UPLOAD_BYTES + 256 * 1024)),
        )
        .route("/_admin/files/delete", post(upload::post_delete_file))
        // 静的ファイル配信
        // ファビコンは `<link rel="icon">` と古いブラウザの自動取得 (`/favicon.ico`) の両方に応答できるよう、
        // 1 ファイル専用の `ServeFile`＋`route_service` でルート直下にも公開する（`styles_dir` 配下なら Docker にもそのまま入る）。
        .route_service(
            "/favicon.ico",
            ServeFile::new(state.styles_dir.join("favicon.ico")),
        )
        .route_service(
            "/favicon.png",
            ServeFile::new(state.styles_dir.join("favicon.png")),
        )
        .nest_service("/styles", ServeDir::new(&state.styles_dir))
        .merge(data_router)
        // ワイルドカード `/{*path}` は固定ルートより後に置く（Axum 0.8 では固有パスが優先される）
        .route("/{*path}", get(content::show_page))
        // `CookieManagerLayer` を掛けることで、全ハンドラで `Cookies` Extractor が使えるようになり、
        // レスポンス時の `Set-Cookie` ヘッダ書き出しも自動で行われる。
        .layer(CookieManagerLayer::new())
        .with_state(state)
}

async fn add_nosniff_header(mut res: Response) -> Response {
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}
