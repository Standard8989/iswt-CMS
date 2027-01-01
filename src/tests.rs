//! ユニットテスト＆HTTP ルーティング自動テスト (`cargo test`)。
//!
//! 実際のポートを開かずに `tower::ServiceExt::oneshot()` を使って、
//! ログイン → 署名 Cookie 取得 → CSRF 付き編集・削除・日記・ファイル添付の一連の流れを検証する。

use std::{fs, sync::Arc, time::SystemTime};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use tower_cookies::Key;

use crate::{
    AppState,
    auth::{AuthState, hash_password, verify_password},
    blog::{eval_query, extract_tags_from_markdown, parse_search_query, parse_tags, url_encode},
    build_app,
    comments::{
        CommentsState, SmtpNotifyConfig, SmtpTlsMode, compute_tripcode, format_author_plain,
        hash_trip_key, parse_comment_author_and_trip, sanitize_header_line,
        send_comment_notification_email,
    },
    content::{PageSummary, is_valid_diary_date, normalize_slug, normalize_writable_slug},
    counter::{CounterState, base64_encode, render_counter_svg},
    render::{WidgetContext, app_version_label, render_markdown, render_markdown_with_widgets},
    site::{SiteConfigState, SiteLayoutState, normalize_dir_key, sanitize_css_length},
    twitter::{
        TwitterConfigState, TwitterInboxState, TwitterJobQueue, TwitterMemoryState,
        TwitterRuntimeEnv, diary_needs_ai_tags, find_due_unsummarized_days,
        merge_tags_into_diary_markdown, parse_generated_diary, process_due_twitter_days,
        sanitize_ai_tags, twitter_day_for_timestamp,
    },
    upload::{resolve_unique_upload_filename, sanitize_upload_filename},
};

const TEST_PASSWORD: &str = "super-secret-test-pw";

fn setup_test_app(cookie_secure: bool) -> (Router, TempDir, std::path::PathBuf) {
    setup_test_app_with_twitter(cookie_secure, None, None, None).0
}

fn setup_test_app_with_twitter(
    cookie_secure: bool,
    api_token: Option<&str>,
    openkodo_base_url: Option<&str>,
    openkodo_api_key: Option<&str>,
) -> ((Router, TempDir, std::path::PathBuf), Arc<AppState>) {
    let dir = TempDir::new().expect("create temp dir");
    let root = dir.path();

    let content_dir = root.join("content");
    let dev_dir = content_dir.join("dev");
    let templates_dir = root.join("templates");
    let styles_dir = root.join("static/styles");
    let data_dir = root.join("static/data");
    let counter_themes_dir = root.join("static/counter");
    fs::create_dir_all(&dev_dir).unwrap();
    fs::create_dir_all(&templates_dir).unwrap();
    fs::create_dir_all(&styles_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&counter_themes_dir).unwrap();

    fs::write(content_dir.join("index.md"), "# トップページ\n\nこんにちは。\n").unwrap();
    fs::write(content_dir.join("about.md"), "# このサイトについて\n\n紹介文。\n").unwrap();
    fs::write(dev_dir.join("index.md"), "# 開発メモ\n\n中身。\n").unwrap();
    fs::write(content_dir.join("menu.md"), "### メニュー\n\n- [Top](/)\n").unwrap();
    fs::write(styles_dir.join("homepage.css"), "body { color: #002; }\n").unwrap();
    fs::copy("static/styles/favicon.png", styles_dir.join("favicon.png")).unwrap();
    fs::copy("static/styles/favicon.ico", styles_dir.join("favicon.ico")).unwrap();
    fs::copy("templates/layout.html", templates_dir.join("layout.html")).unwrap();

    let pw_hash = hash_password(TEST_PASSWORD).expect("hash test password");
    let auth = AuthState::new(Some(pw_hash), Key::generate(), cookie_secure);
    let counter = CounterState::load(root.join("data/counters.json"), counter_themes_dir, cookie_secure);
    let site_config = SiteConfigState::load(
        root.join("data/site_config.json"),
        "Standard",
        "Test site",
    );
    let site_layout = SiteLayoutState::load(root.join("data/layout_config.json"));
    let twitter_env = TwitterRuntimeEnv {
        api_token: api_token.map(ToString::to_string),
        openkodo_api_key: openkodo_api_key.map(ToString::to_string),
        openkodo_base_url: openkodo_base_url
            .unwrap_or("https://api.openkodo.dev/v1")
            .to_string(),
        default_openkodo_model: "deepseek-v4.1-flash-1214".to_string(),
        default_handles: Vec::new(),
        openkodo_max_concurrency: 3,
    };
    let twitter_config = TwitterConfigState::load(root.join("data/twitter_config.json"), &twitter_env);
    let twitter_inbox = TwitterInboxState::load(root.join("data/twitter_inbox.json"));
    let twitter_memory = TwitterMemoryState::load(root.join("data/twitter_memory.json"));
    let twitter_jobs = TwitterJobQueue::new(twitter_env.openkodo_max_concurrency);
    let comments = CommentsState::load(root.join("data/comments.json"), SmtpNotifyConfig::default());

    let state = Arc::new(AppState {
        author: "standard".to_string(),
        content_dir: content_dir.clone(),
        template_path: templates_dir.join("layout.html"),
        styles_dir,
        data_dir,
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

    ((build_app(Arc::clone(&state)), dir, content_dir), state)
}

async fn send_request(
    app: &Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

async fn send_get(app: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, String) {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let (status, _, body) = send_request(app, builder.body(Body::empty()).unwrap()).await;
    (status, body)
}

async fn send_form_post(
    app: &Router,
    uri: &str,
    cookie: Option<&str>,
    pairs: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, String) {
    let encoded = form_encode(pairs);
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    send_request(app, builder.body(Body::from(encoded)).unwrap()).await
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// `Set-Cookie` ヘッダから `name=value` 部分（次のリクエストの `Cookie:` に送る文字列）を抜き出す。
fn extract_session_cookie_pair(headers: &axum::http::HeaderMap) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        if s.starts_with("iswt_session=") {
            return s.split(';').next().map(ToString::to_string);
        }
    }
    None
}

/// HTML 中の `name="csrf_token" value="..."`（またはシングルクォート版）を抜き出す。
fn extract_csrf_token(html: &str) -> Option<String> {
    for (marker, quote) in [
        ("name=\"csrf_token\" value=\"", '"'),
        ("name='csrf_token' value='", '\''),
    ] {
        if let Some(idx) = html.find(marker) {
            let rest = &html[idx + marker.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

async fn login_and_get_cookie_and_csrf(app: &Router) -> (String, String) {
    let (status, headers, _) = send_form_post(
        app,
        "/_admin/login",
        None,
        &[("password", TEST_PASSWORD), ("next", "/")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));

    let cookie_pair = extract_session_cookie_pair(&headers).expect("session cookie");
    let (status, home_html) = send_get(app, "/", Some(&cookie_pair)).await;
    assert_eq!(status, StatusCode::OK);
    let csrf = extract_csrf_token(&home_html).expect("csrf token in admin bar");
    (cookie_pair, csrf)
}

#[test]
fn normalize_slug_accepts_normal_paths_and_blocks_traversal() {
    assert_eq!(normalize_slug(""), Some("index".to_string()));
    assert_eq!(normalize_slug("about.html"), Some("about".to_string()));
    assert_eq!(normalize_slug("dev/"), Some("dev/index".to_string()));
    assert_eq!(normalize_slug("../etc/passwd"), None);
    assert_eq!(normalize_slug(".env"), None);
    assert_eq!(normalize_slug("a\\b"), None);

    assert_eq!(normalize_writable_slug("_admin/hack"), None);
    assert_eq!(normalize_writable_slug("styles/foo"), None);
    assert_eq!(normalize_writable_slug("notes/rust_intro"), Some("notes/rust_intro".to_string()));
}

#[test]
fn markdown_renders_headings_and_links() {
    let html = render_markdown("# 見出し\n\n- [GitHub](https://github.com/)\n");
    assert!(html.contains("<h1>見出し</h1>"));
    assert!(html.contains("href=\"https://github.com/\""));
}

#[test]
fn markdown_widgets_expand_recent_pagelist_and_moecounter_safely() {
    let pages = vec![
        PageSummary {
            slug: "index".to_string(),
            url: "/".to_string(),
            title: "トップ".to_string(),
            tags: vec!["紹介".to_string()],
            diary_date: None,
            twitter_date: None,
            body_text: "# トップ".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
        PageSummary {
            slug: "diary/2026-11-28".to_string(),
            url: "/diary/2026-11-28.html".to_string(),
            title: "Rustメモ".to_string(),
            tags: vec!["Rust".to_string(), "日記".to_string()],
            diary_date: Some("2026-11-28".to_string()),
            twitter_date: None,
            body_text: "# Rustメモ".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
    ];
    let md = "\
### 最近の更新
{{recent:1}}

### 一覧
{{pagelist}}

### カレンダー
{{calendar:2026-11}}

### タグ
{{tags}}

### 検索
{{search}}

### カウンター
{{moecounter:my-site:rule34}}
{{moecounter:bad\"onclick=x:rule34}}

```
{{recent}}
{{moecounter}}
{{calendar}}
```
";
    let ctx = WidgetContext {
        pages: &pages,
        calendar_ym: Some((2026, 11)),
    };
    let html = render_markdown_with_widgets(md, &ctx);
    // `recent:1` は 1 件だけ展開されるため、2 件目 `/diary/2026-11-28.html` は `pagelist` 側の 1 回だけ登場する
    assert!(html.contains("<a href=\"/\">トップ</a>"));
    assert_eq!(html.matches("<a href=\"/diary/2026-11-28.html\">").count(), 1);
    assert!(html.contains("<a href=\"/diary/2026-11-28.html\">Rustメモ</a>"));
    // `calendar:2026-11` は 11/28 の日付リンクと前後月ナビを生成する
    assert!(html.contains("<span>2026年11月</span>"));
    assert!(html.contains("?cal=2026-10"));
    assert!(html.contains("?cal=2026-12"));
    assert!(html.contains("<a href=\"/diary/?date=2026-11-28\">28</a>"));
    // `tags` と `search` が展開される
    assert!(html.contains("href=\"/search?tag=Rust\""));
    assert!(html.contains("action=\"/search\""));
    // `moecounter` は自前エンドポイント `/_counter/{name}.svg?theme={theme}` の `<object>` を生成し、不正文字入りは展開されず生文字として残る
    assert!(html.contains("<object type=\"image/svg+xml\" data=\"/_counter/my-site.svg?theme=rule34\""));
    assert_eq!(html.matches("<object ").count(), 1);
    assert!(html.contains("{{moecounter:bad"));
    // コードブロック内の `{{...}}` は展開されない
    assert!(html.contains("<code>{{recent}}\n{{moecounter}}\n{{calendar}}\n</code>"));
}

#[test]
fn tag_parser_and_markdown_meta_extractor_handle_japanese_and_dedup() {
    assert_eq!(
        parse_tags("Rust, 日記、rust, Axum , "),
        vec!["Rust".to_string(), "日記".to_string(), "Axum".to_string()]
    );
    let md = "# タイトル\n<!-- tags: Rust, 技術ブログ, rust -->\n\n```\n<!-- tags: FakeTag -->\n```\n";
    assert_eq!(
        extract_tags_from_markdown(md),
        vec!["Rust".to_string(), "技術ブログ".to_string()]
    );
}

#[test]
fn argon2_password_hash_verifies_correctly() {
    let hash = hash_password("my-pass-123").unwrap();
    assert!(hash.starts_with("$argon2"));
    assert!(verify_password("my-pass-123", &hash));
    assert!(!verify_password("wrong-pass", &hash));
}

#[test]
fn upload_filename_sanitizer_blocks_unsafe_and_xss_types() {
    assert_eq!(sanitize_upload_filename("photo.png"), Some("photo.png".to_string()));
    assert_eq!(sanitize_upload_filename("C:\\fakepath\\pic_01.jpg"), Some("pic_01.jpg".to_string()));
    assert_eq!(
        sanitize_upload_filename("スクリーンショット (1).png"),
        Some("スクリーンショット (1).png".to_string())
    );
    assert_eq!(
        sanitize_upload_filename("good name & 2026.pdf"),
        Some("good name & 2026.pdf".to_string())
    );
    assert_eq!(sanitize_upload_filename("evil.html"), None);
    assert_eq!(sanitize_upload_filename("vector.svg"), None);
    assert_eq!(sanitize_upload_filename("../secret.png"), Some("secret.png".to_string()));
    assert_eq!(sanitize_upload_filename(".hidden.png"), None);
    assert_eq!(sanitize_upload_filename("bad:name.png"), None);
    assert_eq!(sanitize_upload_filename("bad\0name.png"), None);
    assert_eq!(sanitize_upload_filename("bad<script>.png"), None);
}

#[test]
fn diary_date_validator_checks_calendar_dates() {
    assert!(is_valid_diary_date("2026-11-28"));
    assert!(!is_valid_diary_date("2026-02-30"));
    assert!(!is_valid_diary_date("not-a-date"));
}

#[tokio::test]
async fn http_routes_serve_pages_styles_and_block_traversal() {
    let (app, _guard, _) = setup_test_app(true);

    let (status, html) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<title>トップページ - Standard</title>"));
    assert!(html.contains("こんにちは。"));
    assert!(!html.contains("このカッコ形式"));
    assert!(!html.contains("ログアウト"));

    let (status, html) = send_get(&app, "/about.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("このサイトについて"));

    let (status, html) = send_get(&app, "/dev/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("開発メモ"));

    let (status, html) = send_get(&app, "/pagelist.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("/about.html"));
    assert!(!html.contains("menu.md"));

    let (status, css) = send_get(&app, "/styles/homepage.css", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(css.contains("color: #002"));

    let (status, _) = send_get(&app, "/missing.html", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = send_get(&app, "/../Cargo.toml", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_protects_admin_routes_and_rejects_tampered_cookies_and_bad_csrf() {
    let (app, _guard, _) = setup_test_app(true);

    // 未ログインで管理画面へ行く場合はログインページへリダイレクト
    let (status, _) = send_get(&app, "/_admin/new", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 誤パスワードは 401
    let (status, headers, body) = send_form_post(
        &app,
        "/_admin/login",
        None,
        &[("password", "wrong"), ("next", "https://evil.example/")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(extract_session_cookie_pair(&headers).is_none());
    assert!(body.contains("パスワードが違います"));

    // 正常ログイン（オープンリダイレクト先 `https://evil.example/` は `/` に落とされる）
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // Cookie の値を 1 文字改ざんすると署名検証に失敗して弾かれる
    let tampered = format!("{cookie}x");
    let (status, _) = send_get(&app, "/_admin/new", Some(&tampered)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // CSRF トークン不正は 403 で拒否
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", "invalid-token"),
            ("slug", "hacked"),
            ("markdown", "# nope"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // ログアウト後は元 Cookie でも管理画面に入れない
    let (status, out_headers, _) = send_form_post(
        &app,
        "/_admin/logout",
        Some(&cookie),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        out_headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("iswt_session=;")
    );
}

#[tokio::test]
async fn create_edit_delete_page_and_preserve_brackets_without_kukiki_bug() {
    let (app, _guard, content_dir) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // Kukiki で問題になった `[...]` ブロックを含む新規ページ作成
    let body_v1 = "# テスト記事\n\n[2026-11-28]\n本文です。\n";
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("is_new", "1"),
            ("slug", "notes/test_page"),
            ("markdown", body_v1),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/notes/test_page.html");
    assert_eq!(
        fs::read_to_string(content_dir.join("notes/test_page.md")).unwrap(),
        body_v1
    );

    // `[...]` ブロックを削除した内容で更新 → ちゃんと消えること
    let body_v2 = "# テスト記事\n\nブロックを消しました。\n";
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "notes/test_page"),
            ("markdown", body_v2),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let saved = fs::read_to_string(content_dir.join("notes/test_page.md")).unwrap();
    assert_eq!(saved, body_v2);
    assert!(!saved.contains("[2026-11-28]"));

    let (status, html) = send_get(&app, "/notes/test_page.html", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("ブロックを消しました。"));

    // ページ削除後は 404 になり、空の親ディレクトリも掃除される
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/delete",
        Some(&cookie),
        &[("csrf_token", &csrf), ("slug", "notes/test_page")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!content_dir.join("notes/test_page.md").exists());
    assert!(!content_dir.join("notes").exists());

    let (status, _) = send_get(&app, "/notes/test_page.html", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn diary_save_and_index_listing_work() {
    let (app, _guard, content_dir) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/diary",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("date", "2026-11-28"),
            ("title", "お兄ちゃんのお風呂待ち"),
            ("body", "テストも全部通すぞ。"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/diary/2026-11-28.html");
    assert!(content_dir.join("diary/2026-11-28.md").is_file());

    let (status, html) = send_get(&app, "/diary/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("お兄ちゃんのお風呂待ち"));
    assert!(html.contains("テストも全部通すぞ。"));
}

fn build_multipart_request(
    cookie: &str,
    csrf: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> Request<Body> {
    let boundary = "----iswtTestBoundary";
    let mut multipart_body = Vec::new();
    multipart_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
             Content-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    multipart_body.extend_from_slice(data);
    multipart_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    Request::builder()
        .method("POST")
        .uri("/_admin/files/upload")
        .header(header::COOKIE, cookie)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(multipart_body))
        .unwrap()
}

#[tokio::test]
async fn file_upload_serve_and_delete_work_safely() {
    let (app, _guard, _) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    let req = build_multipart_request(
        &cookie,
        &csrf,
        "sample_img.png",
        "image/png",
        b"\x89PNG\r\n\x1a\nFAKEPNG",
    );
    let (status, _, _) = send_request(&app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // `/data/sample_img.png` で配信され、`nosniff` ヘッダが付くこと
    let req_get = Request::builder()
        .method("GET")
        .uri("/data/sample_img.png")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send_request(&app, req_get).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );

    // ファイル一覧に出て、削除できること
    let (status, list_html) = send_get(&app, "/_admin/files", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list_html.contains("![sample_img.png](/data/sample_img.png)"));

    let (status, _, _) = send_form_post(
        &app,
        "/_admin/files/delete",
        Some(&cookie),
        &[("csrf_token", &csrf), ("filename", "sample_img.png")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _) = send_get(&app, "/data/sample_img.png", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 日本語・スペース・括弧付きファイル名もアップロード／URL配信／削除できること
    let jp_name = "スクリーンショット (1).png";
    let jp_req = build_multipart_request(
        &cookie,
        &csrf,
        jp_name,
        "image/png",
        b"\x89PNG\r\n\x1a\nFAKEPNG_JP",
    );
    let (status, _, _) = send_request(&app, jp_req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, list_html) = send_get(&app, "/_admin/files", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list_html.contains(jp_name));
    assert!(list_html.contains("%20%281%29.png"));
    let href_start = list_html
        .find("href='/data/%")
        .expect("encoded /data/ href should exist")
        + "href='".len();
    let href_end = href_start
        + list_html[href_start..]
            .find('\'')
            .expect("closing quote for href should exist");
    let encoded_url = &list_html[href_start..href_end];
    assert!(list_html.contains(&format!("![{jp_name}]({encoded_url})")));

    let (status, _, _) = send_request(
        &app,
        Request::builder()
            .method("GET")
            .uri(encoded_url)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_form_post(
        &app,
        "/_admin/files/delete",
        Some(&cookie),
        &[("csrf_token", &csrf), ("filename", jp_name)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, _) = send_request(
        &app,
        Request::builder()
            .method("GET")
            .uri(encoded_url)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn security_guards_enforce_rate_limit_upload_allowlist_and_protected_pages() {
    let (app, _guard, _) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 1. 危険な拡張子 (.html) のアップロードは 400 で拒否
    let bad_req = build_multipart_request(
        &cookie,
        &csrf,
        "evil.html",
        "text/html",
        b"<script>alert(1)</script>",
    );
    let (status, _, _) = send_request(&app, bad_req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. index / menu / right の削除と既存ページへの新規上書きは拒否される
    for protected in ["index", "menu", "right"] {
        let (status, _, _) = send_form_post(
            &app,
            "/_admin/delete",
            Some(&cookie),
            &[("csrf_token", &csrf), ("slug", protected)],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("is_new", "1"),
            ("slug", "about"),
            ("markdown", "# overwrite"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. 10 回連続ログイン失敗後は 429 Too Many Requests でロックされる
    for _ in 0..10 {
        let (status, _, _) = send_form_post(
            &app,
            "/_admin/login",
            None,
            &[("password", "wrong-pw")],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/login",
        None,
        &[("password", TEST_PASSWORD)],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn left_and_right_panes_can_be_edited_and_place_widgets_via_markdown() {
    let (app, _guard, content_dir) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 1. まだ right.md が無い状態でも `/_admin/edit/right` は既定雛形で開け、削除フォームは出ない
    let (status, edit_right_html) = send_get(&app, "/_admin/edit/right", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(edit_right_html.contains("右ペイン編集 (right.md)"));
    assert!(edit_right_html.contains("{{pagelist}}"));
    assert!(!edit_right_html.contains("/_admin/delete"));

    // 2. 右ペインを「最近の更新」＋ MoeCounter (rule34) に書き換えて保存すると `/` に戻る
    let right_md = "### 右側カスタム\n\n{{recent:2}}\n\n### 訪問者\n\n{{moecounter:test-site:rule34}}\n";
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "right"),
            ("markdown", right_md),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/");
    assert!(content_dir.join("right.md").is_file());

    // 3. 左ペインも `{{pagelist}}` を含む形へ書き換える
    let left_md = "### 左メニュー改\n\n- [Home](/)\n\n### 全ページ\n\n{{pagelist}}\n";
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "menu"),
            ("markdown", left_md),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/");

    // 4. トップページで左右の編集内容と rule34 カウンターが反映され、/pagelist.html には right.md が混ざらない
    let (status, home_html) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(home_html.contains("<h3>左メニュー改</h3>"));
    assert!(home_html.contains("<h3>右側カスタム</h3>"));
    assert!(home_html.contains("/_counter/test-site.svg?theme=rule34"));

    let (status, list_html) = send_get(&app, "/pagelist.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list_html.contains("/right.html"));
    assert!(!list_html.contains("right.md"));
}

#[tokio::test]
async fn tech_blog_multi_post_tags_full_search_and_calendar_work() {
    let (app, _guard, content_dir) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // サイドバーに {{calendar}} / {{tags}} / {{search}} を配置
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "right"),
            ("markdown", "### カレンダー\n\n{{calendar}}\n\n### タグ\n\n{{tags}}\n\n### 検索\n\n{{search}}\n"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 新規ブログ投稿フォームはデフォルトタグ `diary` が入っている
    let (status, new_diary_html) = send_get(&app, "/_admin/diary", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(new_diary_html.contains("value='diary'"));

    // 1. 同じ日 (2026-11-28) に 3 本投稿（空スラッグ→自動連番、および任意スラッグ）
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/diary",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("date", "2026-11-28"),
            ("tags", "日記, Rust"),
            ("title", "朝の日記"),
            ("body", "朝から Rust を書いた。"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(content_dir.join("diary/2026-11-28.md").is_file());

    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/diary",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("date", "2026-11-28"),
            ("slug", "axum-search"),
            ("tags", "Rust, Axum"),
            ("title", "Axum で全文検索"),
            ("body", "サイト内検索を実装したメモ。"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/diary/2026-11-28-axum-search.html");

    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/diary",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("date", "2026-11-28"),
            ("tags", "日記"),
            ("title", "夜の追記"),
            ("body", "空スラッグでも上書きされず連番になる。"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/diary/2026-11-28-2.html");
    assert!(content_dir.join("diary/2026-11-28.md").is_file());
    assert!(content_dir.join("diary/2026-11-28-2.md").is_file());

    // 2. 通常ページにもタグを付ける（サイト全体検索＋タグ横断の確認）
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/save",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "about"),
            ("markdown", "# このサイトについて\n<!-- tags: Rust, 自己紹介 -->\n\nRust 製の個人サイトです。\n"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 3. サイト全体検索: キーワード & タグ横断で通常ページも日記もヒットする
    let (status, search_rust) = send_get(&app, "/search?tag=Rust", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(search_rust.contains("このサイトについて"));
    assert!(search_rust.contains("Axum で全文検索"));
    assert!(search_rust.contains("朝の日記"));
    assert!(!search_rust.contains("夜の追記"));

    let (status, search_kw) = send_get(&app, "/search?q=%E5%85%A8%E6%96%87%E6%A4%9C%E7%B4%A2", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(search_kw.contains("Axum で全文検索"));
    assert!(!search_kw.contains("朝の日記"));

    // 4. 日記フィルタ (/diary/?date=2026-11-28 / ?tag=日記) & カレンダー (?cal=2026-11)
    let (status, diary_day) = send_get(&app, "/diary/?date=2026-11-28", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(diary_day.contains("朝の日記"));
    assert!(diary_day.contains("Axum で全文検索"));
    assert!(diary_day.contains("夜の追記"));

    let (status, diary_tag) = send_get(&app, "/diary/?tag=%E6%97%A5%E8%A8%98", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(diary_tag.contains("朝の日記"));
    assert!(diary_tag.contains("夜の追記"));
    assert!(!diary_tag.contains("Axum で全文検索"));

    let (status, cal_html) = send_get(&app, "/?cal=2026-11", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(cal_html.contains("<span>2026年11月</span>"));
    assert!(cal_html.contains("<a href=\"/diary/?date=2026-11-28\">28</a>"));

    // 5. 既存記事のフォーム編集 (?entry=...) が別記事を壊さず更新できる
    let (status, edit_form) = send_get(&app, "/_admin/diary?entry=2026-11-28-axum-search", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(edit_form.contains("Axum で全文検索"));
    assert!(edit_form.contains("name='existing_stem' value='2026-11-28-axum-search'"));

    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/diary",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("existing_stem", "2026-11-28-axum-search"),
            ("date", "2026-11-28"),
            ("slug", "axum-search"),
            ("tags", "Rust, Axum, 検索"),
            ("title", "Axum で全文検索（更新版）"),
            ("body", "追記しました。"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/diary/2026-11-28-axum-search.html");
    let (_, updated_page) = send_get(&app, "/diary/2026-11-28-axum-search.html", None).await;
    assert!(updated_page.contains("Axum で全文検索（更新版）"));
    assert!(updated_page.contains("追記しました。"));
}

#[test]
fn query_parser_supports_boolean_ops_parens_tags_and_date_range() {
    let rust_web = PageSummary {
        slug: "diary/2026-11-28-rust-web".to_string(),
        url: "/diary/2026-11-28-rust-web.html".to_string(),
        title: "Rust Web開発".to_string(),
        tags: vec!["Rust".to_string(), "web".to_string()],
        diary_date: Some("2026-11-28".to_string()),
        twitter_date: None,
        body_text: "Axum で書いた".to_string(),
        modified: SystemTime::UNIX_EPOCH,
    };
    let diary_web = PageSummary {
        slug: "diary/2026-11-15-memo".to_string(),
        url: "/diary/2026-11-15-memo.html".to_string(),
        title: "Web日記".to_string(),
        tags: vec!["diary".to_string(), "web".to_string()],
        diary_date: Some("2026-11-15".to_string()),
        twitter_date: None,
        body_text: "CSS の調整".to_string(),
        modified: SystemTime::UNIX_EPOCH,
    };
    let rust_only = PageSummary {
        slug: "diary/2026-11-01-cli".to_string(),
        url: "/diary/2026-11-01-cli.html".to_string(),
        title: "CLIツール".to_string(),
        tags: vec!["Rust".to_string()],
        diary_date: Some("2026-11-01".to_string()),
        twitter_date: None,
        body_text: "CLI".to_string(),
        modified: SystemTime::UNIX_EPOCH,
    };

    // `(tag:Rust OR tag:diary) AND tag:web`
    let parsed = parse_search_query("(tag:Rust OR tag:diary) AND tag:web");
    assert!(parsed.warnings.is_empty());
    let expr = parsed.expr.unwrap();
    assert!(eval_query(&expr, &rust_web));
    assert!(eval_query(&expr, &diary_web));
    assert!(!eval_query(&expr, &rust_only));

    // `since:2026-11-10 until:2026-11-20 -tag:Rust`
    let parsed_date = parse_search_query("since:2026-11-10 until:2026-11-20 -tag:Rust");
    assert!(parsed_date.warnings.is_empty());
    let expr_date = parsed_date.expr.unwrap();
    assert!(!eval_query(&expr_date, &rust_web));
    assert!(eval_query(&expr_date, &diary_web));
    assert!(!eval_query(&expr_date, &rust_only));

    // 不正な括弧・日付があってもパニックせず警告を返しつつ回復する
    let bad = parse_search_query("(tag:Rust OR");
    assert!(!bad.warnings.is_empty());
    assert!(bad.expr.is_some());
}

#[tokio::test]
async fn search_supports_boolean_expressions_and_checkbox_date_filters() {
    let (app, _guard, _) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    for (date, slug, tags, title, body) in [
        ("2026-11-05", "rust-cli", "Rust", "古いRust記事", "CLI の話"),
        ("2026-11-20", "diary-web", "diary, web", "Web日記メモ", "CSS の話"),
        ("2026-11-28", "rust-web", "Rust, web", "AxumとWeb", "Web サーバーの話"),
    ] {
        let (status, _, _) = send_form_post(
            &app,
            "/_admin/diary",
            Some(&cookie),
            &[
                ("csrf_token", &csrf),
                ("date", date),
                ("slug", slug),
                ("tags", tags),
                ("title", title),
                ("body", body),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    fn center_pane(html: &str) -> &str {
        let start = html.find("<div class=\"ccenter\">").unwrap();
        let end = html[start..].find("<div class=\"cright\">").unwrap() + start;
        &html[start..end]
    }

    // 1. 高度な検索式 `(tag:Rust OR tag:diary) AND tag:web`
    let q_expr = url_encode("(tag:Rust OR tag:diary) AND tag:web");
    let (status, html_expr) = send_get(&app, &format!("/search?q={q_expr}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let c_expr = center_pane(&html_expr);
    assert!(c_expr.contains("AxumとWeb"));
    assert!(c_expr.contains("Web日記メモ"));
    assert!(!c_expr.contains("古いRust記事"));

    // 2. フォーム UI の複数タグチェックボックス (`tag_mode=or`) ＋ 日付範囲 (`since`/`until`)
    let (status, html_ui_or) = send_get(
        &app,
        "/search?tag=Rust&tag=diary&tag_mode=or&since=2026-11-10&until=2026-11-25",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let c_or = center_pane(&html_ui_or);
    assert!(c_or.contains("Web日記メモ"));
    assert!(!c_or.contains("古いRust記事"));
    assert!(!c_or.contains("AxumとWeb"));

    // 3. フォーム UI の `tag_mode=and` (`Rust` AND `web`)
    let (status, html_ui_and) =
        send_get(&app, "/search?tag=Rust&tag=web&tag_mode=and", None).await;
    assert_eq!(status, StatusCode::OK);
    let c_and = center_pane(&html_ui_and);
    assert!(c_and.contains("AxumとWeb"));
    assert!(!c_and.contains("Web日記メモ"));
    assert!(!c_and.contains("古いRust記事"));
}

#[test]
fn base64_and_counter_theme_svg_rendering_work() {
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"M"), "TQ==");
    assert_eq!(base64_encode(b"Ma"), "TWE=");
    assert_eq!(base64_encode(b"Man"), "TWFu");

    let dir = TempDir::new().unwrap();
    // 1. テーマ素材未配置時はレトロデジタル SVG フォールバックを返す
    let retro = render_counter_svg(dir.path(), "rule34", 42, 7);
    assert!(retro.contains("<title>Counter: 0000042</title>"));
    assert!(retro.contains("fill=\"#7f9\""));

    // 2. `static/counter/rule34/0..9.gif` があると GIF ヘッダ寸法 (12x24) と Base64 を埋め込んだ SVG になる
    let theme_dir = dir.path().join("rule34");
    fs::create_dir_all(&theme_dir).unwrap();
    let mut fake_gif = Vec::from(*b"GIF89a");
    fake_gif.extend_from_slice(&12u16.to_le_bytes());
    fake_gif.extend_from_slice(&24u16.to_le_bytes());
    fake_gif.extend_from_slice(&[0u8; 4]);
    for d in 0..=9 {
        fs::write(theme_dir.join(format!("{d}.gif")), &fake_gif).unwrap();
    }

    let themed = render_counter_svg(dir.path(), "rule34", 7, 3);
    assert!(themed.contains("width=\"36\" height=\"24\" viewBox=\"0 0 36 24\""));
    assert_eq!(themed.matches("data:image/gif;base64,").count(), 3);

    // 3. `_start.png` / `_end.png` を持つテーマ (`capoo-2` 等) も前後に結合される
    let mut fake_png = Vec::from(*b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR");
    fake_png.extend_from_slice(&10u32.to_be_bytes());
    fake_png.extend_from_slice(&20u32.to_be_bytes());
    fake_png.extend_from_slice(&[8, 6, 0, 0, 0]);
    fs::write(theme_dir.join("_start.png"), &fake_png).unwrap();
    fs::write(theme_dir.join("_end.png"), &fake_png).unwrap();

    let framed = render_counter_svg(dir.path(), "rule34", 7, 3);
    assert!(framed.contains("width=\"56\" height=\"24\" viewBox=\"0 0 56 24\""));
    assert_eq!(framed.matches("data:image/png;base64,").count(), 2);
}

#[tokio::test]
async fn self_hosted_counter_deduplicates_visits_via_cookie_and_persists() {
    let (app, guard, _) = setup_test_app(true);

    // 1. 初回訪問（Cookie 無し）は 0 -> 1 に増えて署名付き Cookie `iswt_counted` を発行する
    let req1 = Request::builder()
        .method("GET")
        .uri("/_counter/standard-dev.svg?theme=rule34")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body1) = send_request(&app, req1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "image/svg+xml; charset=utf-8"
    );
    assert!(
        headers
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    assert!(body1.contains("<title>Counter: 0000001</title>"));

    let mut counted_cookie = None;
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().unwrap();
        if s.starts_with("iswt_counted=") {
            counted_cookie = s.split(';').next().map(ToString::to_string);
        }
    }
    let cookie = counted_cookie.expect("iswt_counted cookie should be set");

    // 2. ページ遷移やリロードで Cookie を持って再アクセスしても 1 のまま増えない
    let (status, body_revisit) =
        send_get(&app, "/_counter/standard-dev.svg?theme=rule34", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body_revisit.contains("<title>Counter: 0000001</title>"));

    // 3. 別の新規訪問者（Cookie 無し）が来ると 2 に増え、`data/counters.json` にも保存される
    let (status, body2) =
        send_get(&app, "/_counter/standard-dev.svg?theme=rule34", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body2.contains("<title>Counter: 0000002</title>"));

    let saved_json = fs::read_to_string(guard.path().join("data/counters.json")).unwrap();
    assert!(saved_json.contains("\"standard-dev\": 2"));
}

#[test]
fn directory_site_config_normalizes_paths_and_inherits_parent_meta() {
    assert_eq!(normalize_dir_key(""), Some(String::new()));
    assert_eq!(normalize_dir_key(" /dev/ "), Some("dev".to_string()));
    assert_eq!(normalize_dir_key("dev/rust/"), Some("dev/rust".to_string()));
    assert_eq!(normalize_dir_key("../etc"), None);
    assert_eq!(normalize_dir_key("_admin/foo"), None);

    let dir = TempDir::new().unwrap();
    let cfg = SiteConfigState::load(dir.path().join("site_config.json"), "DefaultTitle", "DefaultComment");

    // 初期状態は既定値
    assert_eq!(cfg.resolve("dev/rust").site_title, "DefaultTitle");

    // ルートと `dev` を設定すると、`dev/rust` は `dev` を継承し、`diary` はルートを継承する
    cfg.set_dir(
        "",
        crate::site::SiteMeta {
            site_title: "RootTitle".to_string(),
            site_comment: "RootComment".to_string(),
        },
    )
    .unwrap();
    cfg.set_dir(
        "dev",
        crate::site::SiteMeta {
            site_title: "DevTitle".to_string(),
            site_comment: "DevComment".to_string(),
        },
    )
    .unwrap();

    assert_eq!(cfg.resolve("").site_title, "RootTitle");
    assert_eq!(cfg.resolve("diary").site_title, "RootTitle");
    assert_eq!(cfg.resolve("dev").site_title, "DevTitle");
    assert_eq!(cfg.resolve("dev/rust").site_title, "DevTitle");
}

#[tokio::test]
async fn per_directory_site_title_and_comment_can_be_configured_via_admin_ui() {
    let (app, guard, content_dir) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 1. サブディレクトリ `dev/rust/note.md` を追加
    fs::create_dir_all(content_dir.join("dev/rust")).unwrap();
    fs::write(content_dir.join("dev/rust/note.md"), "# Rustメモ\n\n中身。\n").unwrap();

    // 2. ルートと `dev` の `site_title` / `site_comment` を `/_admin/site` から設定
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/site",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("dir", ""),
            ("site_title", "My Main Site"),
            ("site_comment", "Main subtitle"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, _) = send_form_post(
        &app,
        "/_admin/site",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("dir", "dev"),
            ("site_title", "Dev Lab"),
            ("site_comment", "Coding notes"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 3. `/` はルート設定、`/dev/` と `/dev/rust/note.html` は `dev` 設定、`/diary/` はルート継承
    let (_, root_html) = send_get(&app, "/", None).await;
    assert!(root_html.contains("<h1 class=\"site-title\"><a href=\"/\">My Main Site</a></h1>"));
    assert!(root_html.contains("<div class=\"subtitle\">Main subtitle</div>"));

    let (_, dev_html) = send_get(&app, "/dev/", None).await;
    assert!(dev_html.contains("<h1 class=\"site-title\"><a href=\"/\">Dev Lab</a></h1>"));
    assert!(dev_html.contains("<div class=\"subtitle\">Coding notes</div>"));

    let (_, nested_html) = send_get(&app, "/dev/rust/note.html", None).await;
    assert!(nested_html.contains("<h1 class=\"site-title\"><a href=\"/\">Dev Lab</a></h1>"));
    assert!(nested_html.contains("<div class=\"subtitle\">Coding notes</div>"));

    let (_, diary_html) = send_get(&app, "/diary/", None).await;
    assert!(diary_html.contains("<h1 class=\"site-title\"><a href=\"/\">My Main Site</a></h1>"));

    // 4. `/_admin/site/delete` で `dev` の個別設定を解除するとルート設定を継承する
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/site/delete",
        Some(&cookie),
        &[("csrf_token", &csrf), ("dir", "dev")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (_, dev_after_reset) = send_get(&app, "/dev/", None).await;
    assert!(dev_after_reset.contains("<h1 class=\"site-title\"><a href=\"/\">My Main Site</a></h1>"));
    assert!(guard.path().join("data/site_config.json").is_file());
}

#[test]
fn markdown_parses_inline_and_display_math_without_italic_corruption() {
    let md = "漸化式は $a_i + b_j = c_{i,j}$ で、総和は\n\n$$\n\\sum_{k=1}^n k = \\frac{n(n+1)}{2}\n$$\n\nです。\n";
    let html = render_markdown(md);
    assert!(html.contains("<span class=\"math math-inline\">a_i + b_j = c_{i,j}</span>"));
    assert!(html.contains("<span class=\"math math-display\">"));
    assert!(!html.contains("<em>"));
}

#[tokio::test]
async fn layout_loads_katex_and_highlightjs_only_when_needed() {
    let (app, _guard, content_dir) = setup_test_app(true);

    // 1. コードも数式も無い通常ページには KaTeX / Highlight.js を読み込まない
    let (status, plain_html) = send_get(&app, "/about.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!plain_html.contains("katex.min.js"));
    assert!(!plain_html.contains("highlight.min.js"));

    // 2. コードブロックと数式を含む記事にはそれぞれ自動差し込みされる
    fs::write(
        content_dir.join("algo.md"),
        "# 競プロメモ\n\n計算量は $O(N \\log N)$ です。\n\n```rust\nfn main() { println!(\"ok\"); }\n```\n",
    )
    .unwrap();
    let (status, algo_html) = send_get(&app, "/algo.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(algo_html.contains("<span class=\"math math-inline\">O(N \\log N)</span>"));
    assert!(algo_html.contains("<pre><code class=\"language-rust\">"));
    assert!(algo_html.contains("katex.min.js"));
    assert!(algo_html.contains("highlight.min.js"));
    assert!(algo_html.contains("languages/rust.min.js"));
}

#[tokio::test]
async fn favicon_links_and_binary_routes_work() {
    let (app, _guard, _) = setup_test_app(true);

    let (status, html) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<link rel=\"icon\" type=\"image/png\" sizes=\"150x150\" href=\"/favicon.png\">"));
    assert!(html.contains("<link rel=\"icon\" href=\"/favicon.ico\" sizes=\"any\">"));
    assert!(html.contains("<link rel=\"apple-touch-icon\" href=\"/favicon.png\">"));

    let png_res = app
        .clone()
        .oneshot(Request::builder().method("GET").uri("/favicon.png").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(png_res.status(), StatusCode::OK);
    assert_eq!(
        png_res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    let png_bytes = png_res.into_body().collect().await.unwrap().to_bytes();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let ico_res = app
        .clone()
        .oneshot(Request::builder().method("GET").uri("/favicon.ico").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ico_res.status(), StatusCode::OK);
    let ico_ct = ico_res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ico_ct.starts_with("image/"), "unexpected ico content-type: {ico_ct}");
    let ico_bytes = ico_res.into_body().collect().await.unwrap().to_bytes();
    assert!(ico_bytes.starts_with(&[0, 0, 1, 0]));
}

#[test]
fn markdown_images_link_to_original_and_css_constrains_display_box() {
    // 1. 単独画像は原寸画像へのリンクで包まれる
    let plain = render_markdown("![スクリーンショット](/data/shot%20%281%29.png)");
    assert!(plain.contains(
        "<a href=\"/data/shot%20%281%29.png\" title=\"クリックで原寸表示\"><img src=\"/data/shot%20%281%29.png\" alt=\"スクリーンショット\" /></a>"
    ));

    // 2. title 指定時はそのまま title を引き継ぐ
    let titled = render_markdown("![説明](/data/a.png \"キャプション\")");
    assert!(titled.contains("<a href=\"/data/a.png\" title=\"キャプション\"><img src=\"/data/a.png\" alt=\"説明\" title=\"キャプション\" /></a>"));

    // 3. 既に明示リンクで包まれている画像は二重リンクにしない
    let linked = render_markdown("[![バナー](/data/banner.png)](https://example.com/)");
    assert!(linked.contains("<a href=\"https://example.com/\"><img src=\"/data/banner.png\" alt=\"バナー\" /></a>"));
    assert!(!linked.contains("href=\"/data/banner.png\""));

    // 4. 危険なスキームは自動リンクしない
    let unsafe_img = render_markdown("![x](javascript:alert(1))");
    assert!(!unsafe_img.contains("<a "));

    // 5. 本番 CSS が本文画像をアスペクト比維持のまま長方形枠内に収める設定・ブロック配置になっている
    let css = fs::read_to_string("static/styles/homepage.css").unwrap();
    assert!(css.contains("div.ccenter img"));
    assert!(css.contains("display: block;"));
    assert!(css.contains("div.ccenter a:has(> img)"));
    assert!(css.contains("max-width: min(100%, 480px);"));
    assert!(css.contains("max-height: 360px;"));
    assert!(css.contains("width: auto;"));
    assert!(css.contains("height: auto;"));
}

#[tokio::test]
async fn layout_includes_cache_busted_css_link_and_serves_with_query() {
    let (app, _guard, _) = setup_test_app(true);
    let (status, html) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    let marker = "href=\"/styles/homepage.css?v=";
    let start = html.find(marker).expect("cache-busted css link") + "href=\"".len();
    let end = start + html[start..].find('"').unwrap();
    let css_url = &html[start..end];

    let (css_status, css_body) = send_get(&app, css_url, None).await;
    assert_eq!(css_status, StatusCode::OK);
    assert!(css_body.contains("color: #002"));

    // フッターにバージョン表記（例: `v0.1.0+xxxxxxx`）が表示される
    let expected_ver = app_version_label();
    assert!(expected_ver.starts_with(&format!("v{}", env!("CARGO_PKG_VERSION"))));
    assert!(html.contains(&format!("(powered by iswt-CMS {expected_ver})")));
}

#[test]
fn unique_upload_filename_appends_suffix_within_utf8_byte_limit() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        resolve_unique_upload_filename(dir.path(), "shot.png"),
        Some("shot.png".to_string())
    );
    fs::write(dir.path().join("shot.png"), b"1").unwrap();
    assert_eq!(
        resolve_unique_upload_filename(dir.path(), "shot.png"),
        Some("shot-2.png".to_string())
    );
    fs::write(dir.path().join("shot-2.png"), b"2").unwrap();
    assert_eq!(
        resolve_unique_upload_filename(dir.path(), "shot.png"),
        Some("shot-3.png".to_string())
    );

    // 200B ギリギリの日本語名でも UTF-8 境界を壊さずに `-2` を付けられる
    let long_name = format!("{}.png", "あ".repeat(65)); // 65 * 3 + 4 = 199B
    fs::write(dir.path().join(&long_name), b"3").unwrap();
    let unique = resolve_unique_upload_filename(dir.path(), &long_name).unwrap();
    assert!(unique.ends_with("-2.png"));
    assert!(unique.len() <= 200);
}

#[tokio::test]
async fn editor_inline_json_upload_and_attachment_panel_work() {
    let (app, _guard, _) = setup_test_app(true);

    // 1. 未ログインは 401 JSON
    let unauth_req = Request::builder()
        .method("POST")
        .uri("/_admin/files/upload-json")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=----b")
        .body(Body::from("------b--\r\n"))
        .unwrap();
    let (status, _, body) = send_request(&app, unauth_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("管理者ログインが必要です"));

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 2. 日記編集フォームとページ編集フォームの両方に埋め込みアップロード欄が出る（DOMContentLoaded 待機付き）
    let (status, diary_html) = send_get(&app, "/_admin/diary", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(diary_html.contains("data-target='body'"));
    assert!(diary_html.contains("/_admin/files/upload-json"));
    assert!(diary_html.contains("DOMContentLoaded"));
    assert!(diary_html.contains("<p><label for='body'>本文 (Markdown):</label></p>"));

    let (status, new_html) = send_get(&app, "/_admin/new", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(new_html.contains("data-target='markdown'"));

    // 3. CSRF 不一致は 403 JSON
    let mut bad_csrf_req = build_multipart_request(
        &cookie,
        "wrong-csrf",
        "shot.png",
        "image/png",
        b"\x89PNG\r\n\x1a\nA",
    );
    *bad_csrf_req.uri_mut() = "/_admin/files/upload-json".parse().unwrap();
    let (status, _, _) = send_request(&app, bad_csrf_req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. 不正拡張子は 400 JSON
    let mut bad_ext_req = build_multipart_request(
        &cookie,
        &csrf,
        "evil.html",
        "text/html",
        b"<script>1</script>",
    );
    *bad_ext_req.uri_mut() = "/_admin/files/upload-json".parse().unwrap();
    let (status, _, _) = send_request(&app, bad_ext_req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 5. 同名ファイルを連続アップロードすると自動で `-2` が付いて上書きせず両方残る
    let mut req1 = build_multipart_request(
        &cookie,
        &csrf,
        "スクリーンショット (1).png",
        "image/png",
        b"\x89PNG\r\n\x1a\nONE",
    );
    *req1.uri_mut() = "/_admin/files/upload-json".parse().unwrap();
    let (status, _, body1) = send_request(&app, req1).await;
    assert_eq!(status, StatusCode::OK);
    let json1: serde_json::Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(json1["filename"], "スクリーンショット (1).png");
    assert_eq!(json1["is_image"], true);
    assert!(json1["snippet"].as_str().unwrap().starts_with("![スクリーンショット (1).png](/data/"));

    let mut req2 = build_multipart_request(
        &cookie,
        &csrf,
        "スクリーンショット (1).png",
        "image/png",
        b"\x89PNG\r\n\x1a\nTWO",
    );
    *req2.uri_mut() = "/_admin/files/upload-json".parse().unwrap();
    let (status, _, body2) = send_request(&app, req2).await;
    assert_eq!(status, StatusCode::OK);
    let json2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(json2["filename"], "スクリーンショット (1)-2.png");

    // 6. 日記画面を開き直すと既存ファイル一覧ピッカーにも反映されている
    let (status, diary_html_after) = send_get(&app, "/_admin/diary", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(diary_html_after.contains("スクリーンショット (1).png"));
    assert!(diary_html_after.contains("スクリーンショット (1)-2.png"));
    assert!(diary_html_after.contains("<span class='editor-file-count'>2</span>"));
}

#[test]
fn twitter_cutoff_hour_and_due_days_work() {
    // 2026-12-25 06:59:59 JST == 2026-12-24 21:59:59 UTC
    let before_cutoff = chrono::DateTime::parse_from_rfc3339("2026-12-25T06:59:59+09:00").unwrap();
    // 2026-12-25 07:00:00 JST == 2026-12-24 22:00:00 UTC
    let at_cutoff = chrono::DateTime::parse_from_rfc3339("2026-12-25T07:00:00+09:00").unwrap();

    assert_eq!(
        twitter_day_for_timestamp(before_cutoff, 7).format("%Y-%m-%d").to_string(),
        "2026-12-24"
    );
    assert_eq!(
        twitter_day_for_timestamp(at_cutoff, 7).format("%Y-%m-%d").to_string(),
        "2026-12-25"
    );
    assert_eq!(
        twitter_day_for_timestamp(at_cutoff, 0).format("%Y-%m-%d").to_string(),
        "2026-12-25"
    );

    let mut inbox = crate::twitter::TwitterInboxData::default();
    inbox.tweets.push(crate::twitter::TweetItem {
        id: "1001".to_string(),
        handle: "alice".to_string(),
        text: "深夜作業".to_string(),
        created_at: "2026-12-25T02:00:00+09:00".to_string(),
        url: "https://x.com/alice/status/1001".to_string(),
        is_reply: false,
        is_retweet: false,
        is_quote: false,
        quoted_author: None,
        quoted_text: None,
        quoted_url: None,
        media_urls: Vec::new(),
        source_browser: Some("edge".to_string()),
        ingested_at: "2026-12-25T02:01:00+09:00".to_string(),
    });

    // 12/25 06:59 JST 時点では 12/24 分はまだ収集中なので締切到来に含まれない
    let now_before = before_cutoff.with_timezone(&chrono::Utc);
    assert!(find_due_unsummarized_days(&inbox, 7, now_before).is_empty());

    // 12/25 07:00 JST を迎えると 12/24 分が確定する
    let now_at = at_cutoff.with_timezone(&chrono::Utc);
    assert_eq!(
        find_due_unsummarized_days(&inbox, 7, now_at),
        vec!["2026-12-24".to_string()]
    );

    // 要約済み登録後は対象外、ただし後から別ブラウザ分の1件が増えたら再要約対象になる
    inbox.summarized_days.insert(
        "2026-12-24".to_string(),
        crate::twitter::SummarizedDayInfo {
            generated_at: "2026-12-25T07:05:00+09:00".to_string(),
            tweet_count: 1,
            model: "deepseek-v4.1-flash-1214".to_string(),
            slug: "twitter/2026-12-24".to_string(),
        },
    );
    assert!(find_due_unsummarized_days(&inbox, 7, now_at).is_empty());

    inbox.tweets.push(crate::twitter::TweetItem {
        id: "1002".to_string(),
        handle: "alice".to_string(),
        text: "朝のツイート".to_string(),
        created_at: "2026-12-25T05:30:00+09:00".to_string(),
        url: "https://x.com/alice/status/1002".to_string(),
        is_reply: false,
        is_retweet: false,
        is_quote: false,
        quoted_author: None,
        quoted_text: None,
        quoted_url: None,
        media_urls: Vec::new(),
        source_browser: Some("firefox".to_string()),
        ingested_at: "2026-12-25T05:35:00+09:00".to_string(),
    });
    assert_eq!(
        find_due_unsummarized_days(&inbox, 7, now_at),
        vec!["2026-12-24".to_string()]
    );
}

#[test]
fn twitter_diary_is_isolated_from_recent_pagelist_and_calendar() {
    let pages = vec![
        PageSummary {
            slug: "index".to_string(),
            url: "/".to_string(),
            title: "トップ".to_string(),
            tags: Vec::new(),
            diary_date: None,
            twitter_date: None,
            body_text: "# トップ".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
        PageSummary {
            slug: "twitter/2026-12-24".to_string(),
            url: "/twitter/2026-12-24.html".to_string(),
            title: "2026-12-24 の Twitter 日記".to_string(),
            tags: vec!["twitter-diary".to_string(), "alice".to_string()],
            diary_date: None,
            twitter_date: Some("2026-12-24".to_string()),
            body_text: "# 2026-12-24 の Twitter 日記".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
    ];
    let md = "\
### 最近の更新
{{recent:10}}

### 一覧
{{pagelist}}

### カレンダー
{{calendar:2026-12}}

### Twitter日記
{{twitter_recent:5}}

### Twitterカレンダー
{{twitter_calendar:2026-12}}
";
    let html = render_markdown_with_widgets(
        md,
        &WidgetContext {
            pages: &pages,
            calendar_ym: Some((2026, 12)),
        },
    );

    let (before_tw, tw_section) = html.split_once("<h3>Twitter日記</h3>").unwrap();
    assert!(!before_tw.contains("2026-12-24 の Twitter 日記"));
    assert!(!before_tw.contains("/diary/?date=2026-12-24"));
    assert!(!before_tw.contains("/twitter/?date=2026-12-24"));
    assert!(tw_section.contains("/twitter/2026-12-24.html"));
    assert!(tw_section.contains("2026-12-24 の Twitter 日記"));
    assert!(tw_section.contains("/twitter/?date=2026-12-24"));
}

#[tokio::test]
async fn twitter_api_ingest_admin_openkodo_and_routing_work() {
    // 1. ISWT_API_TOKEN 未設定時は 503
    let ((unconf_app, _ug, _), _) = setup_test_app_with_twitter(true, None, None, None);
    let (status, _, _) = send_request(
        &unconf_app,
        Request::builder()
            .method("GET")
            .uri("/_api/twitter/config")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // 2. ローカルモック OpenKodo サーバーを起動（受信リクエストの中身も保存して後で検査）
    let captured_requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_requests);
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let cap = Arc::clone(&captured_clone);
            async move {
                cap.lock().unwrap().push(payload);
                axum::Json(serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": "TITLE: 「バケツプリンとTwitter日記」\n\n## 見出しは消える\n（こっそりメモを広げながら）お兄ちゃん、今日は Rust の Twitter 日記機能を仕上げてテストまで通してたみたいだね。\n\n昨日の作業から続いてて、ゆいもちゃんと見てるんだからね！"
                        }
                    }]
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("secret-ext-token"),
        Some(&mock_base),
        Some("mock-openkodo-key"),
    );

    // 過去日の Twitter 日記・通常日記・未来日の日記を事前に配置（過去は参照され、未来は除外される）
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::create_dir_all(content_dir.join("diary")).unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-21.md"),
        "# 2026-12-21 の Twitter 日記\n<!-- tags: twitter-diary -->\n\n## ゆいの日記\n\n一昨日の夜、お兄ちゃんは仕様を悩んでた。\n\n## ツイートログ\n\n- ダミー\n",
    )
    .unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-25.md"),
        "# 2026-12-25 の Twitter 日記\n\n## ゆいの日記\n\n未来のネタバレは参照されないはず。\n",
    )
    .unwrap();
    fs::write(
        content_dir.join("diary/2026-12-22.md"),
        "# Docker移行日記\n<!-- tags: diary -->\n\n昨日サーバーの設定を整えた。\n",
    )
    .unwrap();

    // 3. Bearer 認証の検証 + 設定同期 API
    let (status, _, _) = send_request(
        &app,
        Request::builder()
            .method("GET")
            .uri("/_api/twitter/config")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, headers, cfg_body) = send_request(
        &app,
        Request::builder()
            .method("GET")
            .uri("/_api/twitter/config")
            .header(header::AUTHORIZATION, "Bearer secret-ext-token")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["cutoff_hour"], 7);
    assert_eq!(cfg_json["include_media"], true);
    assert_eq!(cfg_json["handles"].as_array().unwrap().len(), 0);

    // 4. 管理画面 /_admin/twitter でハンドルを設定
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    let (status, admin_html) = send_get(&app, "/_admin/twitter", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_html.contains("Twitter 日記管理"));

    let (status, _, _) = send_form_post(
        &app,
        "/_admin/twitter",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("enabled", "1"),
            ("handles", "@Alice_dev, Bob_sub"),
            ("include_quotes", "1"),
            ("cutoff_hour", "7"),
            ("openkodo_model", "deepseek-v4.1-flash-1214"),
            ("extra_prompt", "簡潔にお願い"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 5. /_api/twitter/ingest へ Edge と Firefox 想定で送信（他人のツイート/RT/リプライは厳密除外）
    let ingest_payload = serde_json::json!({
        "schema_version": 1,
        "source": "x-web",
        "browser": "edge",
        "collected_at": "2026-12-23T12:01:00Z",
        "tweets": [
            {
                "id": "2001",
                "handle": "alice_dev",
                "display_name": "アリス",
                "text": "モック連携の設計を詰めた！ <script>evil()</script> {{recent}}",
                "created_at": "2026-12-23T12:00:00+09:00",
                "url": "https://x.com/alice_dev/status/2001",
                "page_url": "https://x.com/home",
                "is_reply": false,
                "reply_to": [],
                "is_retweet": false,
                "reposted_by": null,
                "is_quote": true,
                "quoted_author": "@bob_sub",
                "quoted_handle": "bob_sub",
                "quoted_text": "サブ垢で引用メモ",
                "quoted_url": "javascript:alert(1)",
                "media_urls": ["https://pbs.twimg.com/media/should_ignore.jpg"],
                "external_links": ["https://example.com/note"]
            },
            {
                "id": "2002",
                "handle": "stranger",
                "text": "他人のツイートは絶対に弾く",
                "created_at": "2026-12-23T13:00:00+09:00"
            },
            {
                "id": "2003",
                "handle": "Alice_dev",
                "text": "リプライは除外設定中",
                "created_at": "2026-12-23T14:00:00+09:00",
                "is_reply": true
            },
            {
                "id": "2004",
                "handle": "Bob_sub",
                "text": "リポストは除外設定中",
                "created_at": "2026-12-23T15:00:00+09:00",
                "is_retweet": true
            }
        ]
    });
    let (status, _, ingest_body) = send_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/_api/twitter/ingest")
            .header(header::AUTHORIZATION, "Bearer secret-ext-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(ingest_payload.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inj: serde_json::Value = serde_json::from_str(&ingest_body).unwrap();
    assert_eq!(inj["accepted"], 1);
    assert_eq!(inj["duplicates"], 0);
    assert_eq!(inj["rejected"], 3);

    // Firefox 側から同一ツイート + もう1件（翌朝 06:30 JST = 12/23 日扱い）を受信
    let ff_payload = serde_json::json!({
        "browser": "firefox",
        "tweets": [
            {
                "id": "2001",
                "handle": "alice_dev",
                "text": "重複送信",
                "created_at": "2026-12-23T12:00:00+09:00"
            },
            {
                "id": "2005",
                "handle": "Bob_sub",
                "text": "翌朝6時半なので 2026-12-23 分に含まれる",
                "created_at": "2026-12-24T06:30:00+09:00"
            }
        ]
    });
    let (status, _, ff_body) = send_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/_api/twitter/ingest")
            .header(header::AUTHORIZATION, "Bearer secret-ext-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(ff_payload.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ff_json: serde_json::Value = serde_json::from_str(&ff_body).unwrap();
    assert_eq!(ff_json["accepted"], 1);
    assert_eq!(ff_json["duplicates"], 1);

    // 6. 締切後時刻を想定して OpenKodo 自動まとめを実行
    let client = reqwest::Client::new();
    let after_cutoff = chrono::DateTime::parse_from_rfc3339("2026-12-24T07:05:00+09:00")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let processed = process_due_twitter_days(&state, &client, after_cutoff).await;
    assert_eq!(processed, 1);

    let generated_md = fs::read_to_string(content_dir.join("twitter/2026-12-23.md")).unwrap();
    assert!(generated_md.contains("# 2026-12-23「バケツプリンとTwitter日記」"));
    assert!(generated_md.contains("<!-- tags: twitter-diary -->"));
    assert!(!generated_md.contains("<!-- tags: twitter-diary, alice_dev"));
    assert!(generated_md.contains("## ゆいの日記"));
    assert!(generated_md.contains("<details>\n<summary>ツイートログ（2件）</summary>"));
    assert!(generated_md.contains("お兄ちゃん、今日は Rust の Twitter 日記機能を仕上げてテストまで通してたみたいだね。"));
    assert!(generated_md.contains("`[引用/画像1枚]`"));
    assert!(!generated_md.contains("javascript:alert(1)"));
    assert!(!generated_md.contains("pbs.twimg.com"));

    // モック OpenKodo へ送られたプロンプトに「ゆい口調」「過去日記」「画像URL」「十分長い max_tokens」が含まれ、未来日記が除外されていること
    {
        let reqs = captured_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]["max_tokens"].as_u64().unwrap_or(0) >= 4096);
        let sys_prompt = reqs[0]["messages"][0]["content"].as_str().unwrap();
        let user_content = &reqs[0]["messages"][1]["content"];
        let (user_prompt, image_urls) = match user_content {
            serde_json::Value::String(s) => (s.clone(), Vec::new()),
            serde_json::Value::Array(parts) => {
                let mut text_all = String::new();
                let mut imgs = Vec::new();
                for part in parts {
                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                        text_all.push_str(t);
                    }
                    if let Some(u) = part
                        .get("image_url")
                        .and_then(|v| v.get("url"))
                        .and_then(|v| v.as_str())
                    {
                        imgs.push(u.to_string());
                    }
                }
                (text_all, imgs)
            }
            other => panic!("unexpected user content shape: {other:?}"),
        };
        assert!(sys_prompt.contains("結衣（ゆい）"));
        assert!(sys_prompt.contains("第三者の読者"));
        assert!(sys_prompt.contains("話し言葉"));
        assert!(sys_prompt.contains("TITLE: "));
        assert!(sys_prompt.contains("500〜1,000文字"));
        assert!(user_prompt.contains("一昨日の夜、お兄ちゃんは仕様を悩んでた。"));
        assert!(user_prompt.contains("Docker移行日記"));
        assert!(!user_prompt.contains("未来のネタバレは参照されないはず。"));
        assert_eq!(
            image_urls,
            vec!["https://pbs.twimg.com/media/should_ignore.jpg".to_string()]
        );
    }

    // 7. 公開ルート検証: /twitter/ には出て、/pagelist.html や /diary/ には混ざらず、/search ではヒットする
    let (status, tw_index) = send_get(&app, "/twitter/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(tw_index.contains("2026-12-23「バケツプリンとTwitter日記」"));
    assert!(tw_index.contains("翌朝6時半なので 2026-12-23 分に含まれる"));
    assert!(!tw_index.contains("<script>evil()</script>"));

    let (status, tw_detail) = send_get(&app, "/twitter/2026-12-23.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(tw_detail.contains("ゆいの日記"));
    assert!(tw_detail.contains("<details>"));
    assert!(tw_detail.contains("<summary>ツイートログ（2件）</summary>"));
    assert!(!tw_detail.contains("他人のツイートは絶対に弾く"));

    let (status, pagelist_html) = send_get(&app, "/pagelist.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!pagelist_html.contains("/twitter/2026-12-23.html"));

    let (status, diary_html) = send_get(&app, "/diary/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!diary_html.contains("2026-12-23「バケツプリンとTwitter日記」"));

    // 通常検索からは分離され、`scope=twitter` 検索でのみヒットする
    let (status, regular_search_html) = send_get(
        &app,
        "/search?tag=twitter-diary&since=2026-12-23&until=2026-12-23",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!regular_search_html.contains("2026-12-23「バケツプリンとTwitter日記」"));

    let (status, search_html) = send_get(
        &app,
        "/search?scope=twitter&tag=twitter-diary&since=2026-12-23&until=2026-12-23",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(search_html.contains("2026-12-23「バケツプリンとTwitter日記」"));
    assert!(search_html.contains("/twitter/2026-12-23.html"));

    // 8. 手動再生成フォーム POST /_admin/twitter/generate は即キュー投入して 303 リダイレクトする
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/twitter/generate",
        Some(&cookie),
        &[("csrf_token", &csrf), ("day", "2026-12-23")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/_admin/twitter?queued=2026-12-23"
    );
}

#[test]
fn twitter_diary_title_parser_and_fallback_work() {
    let tweets = vec![crate::twitter::TweetItem {
        id: "1".to_string(),
        handle: "alice".to_string(),
        text: "今日はバケツプリンを作った！".to_string(),
        created_at: "2026-12-23T12:00:00+09:00".to_string(),
        url: "https://x.com/alice/status/1".to_string(),
        is_reply: false,
        is_retweet: false,
        is_quote: false,
        quoted_author: None,
        quoted_text: None,
        quoted_url: None,
        media_urls: Vec::new(),
        source_browser: None,
        ingested_at: "2026-12-23T12:01:00+09:00".to_string(),
    }];

    // 全角コロン・カギ括弧・危険文字が含まれても綺麗にサニタイズされる
    let parsed = parse_generated_diary(
        "TITLE：『プリンと深夜作業<script>{{recent}}』\n---\n本文1行目。\n\n本文2行目。",
        &tweets,
    )
    .unwrap();
    assert_eq!(parsed.title, "プリンと深夜作業scriptrecent");
    assert_eq!(parsed.body, "本文1行目。\n\n本文2行目。");

    // TITLE 行が無くてもツイートから安全なフォールバックタイトルを付ける
    let fallback = parse_generated_diary("本文だけの出力になった場合。", &tweets).unwrap();
    assert!(fallback.title.contains("今日はバケツプリン"));
    assert_eq!(fallback.body, "本文だけの出力になった場合。");
}

#[tokio::test]
async fn pane_layout_config_and_admin_settings_work() {
    // 1. CSS 長さサニタイザのテスト
    assert_eq!(sanitize_css_length("240"), Some("240px".to_string()));
    assert_eq!(sanitize_css_length(" 16.5rem "), Some("16.5rem".to_string()));
    assert_eq!(sanitize_css_length("10em"), Some("10em".to_string()));
    assert!(sanitize_css_length("50px").is_none());
    assert!(sanitize_css_length("9999px").is_none());
    assert!(sanitize_css_length("10em; color:red").is_none());

    // 2. HTTP ルート経由でのペイン設定テスト
    let (app, _guard, _) = setup_test_app(true);
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 初期状態は wrap & デフォルト幅
    let (status, top_initial) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(top_initial.contains("cwrap pane-titles-wrap"));
    assert!(top_initial.contains("--cleft-width: 11.5em; --cright-width: 14.5em;"));

    let (status, admin_site) = send_get(&app, "/_admin/site", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_site.contains("ペイン幅・タイトル表示設定"));

    // 不正な幅指定は 400 (フォームエラー表示) で保存されない
    let (status, _, bad_resp) = send_form_post(
        &app,
        "/_admin/site/layout",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("left_pane_width", "9999px"),
            ("right_pane_width", "16em"),
            ("wrap_pane_titles", "0"),
            ("nowrap_behavior", "ellipsis"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(bad_resp.contains("100〜600px"));

    // 1行 + 省略 (`ellipsis`) + 幅指定 (`220`, `18rem`) を保存
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/site/layout",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("left_pane_width", "220"),
            ("right_pane_width", "18rem"),
            ("wrap_pane_titles", "0"),
            ("nowrap_behavior", "ellipsis"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, top_ellipsis) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(top_ellipsis.contains("cwrap pane-titles-ellipsis"));
    assert!(top_ellipsis.contains("--cleft-width: 220px; --cright-width: 18rem;"));

    // 1行 + ペイン幅自動拡張 (`expand`) へ切り替え
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/site/layout",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("left_pane_width", "13em"),
            ("right_pane_width", "15em"),
            ("wrap_pane_titles", "0"),
            ("nowrap_behavior", "expand"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, top_expand) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(top_expand.contains("cwrap pane-titles-expand"));
    assert!(top_expand.contains("--cleft-width: 13em; --cright-width: 15em;"));
}

#[tokio::test]
async fn twitter_generate_queue_respects_concurrency_limit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let current_in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let total_calls = Arc::new(AtomicUsize::new(0));

    let cur_clone = Arc::clone(&current_in_flight);
    let max_clone = Arc::clone(&max_in_flight);
    let tot_clone = Arc::clone(&total_calls);

    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move || {
            let cur = Arc::clone(&cur_clone);
            let max = Arc::clone(&max_clone);
            let tot = Arc::clone(&tot_clone);
            async move {
                let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(active, Ordering::SeqCst);
                tot.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                cur.fetch_sub(1, Ordering::SeqCst);
                axum::Json(serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": "TITLE: 並列制限テストの日記\n\nバックグラウンドキューから安全に生成されたテスト日記だよ。"
                        }
                    }]
                }))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("queue-token"),
        Some(&mock_base),
        Some("queue-openkodo-key"),
    );

    // 10 日分のツイートを登録
    let mut items = Vec::new();
    for day_num in 1..=10 {
        items.push(crate::twitter::TweetItem {
            id: format!("900{day_num}"),
            handle: "alice".to_string(),
            text: format!("12月{day_num}日のツイートテスト"),
            created_at: format!("2026-12-{day_num:02}T12:00:00+09:00"),
            url: format!("https://x.com/alice/status/900{day_num}"),
            is_reply: false,
            is_retweet: false,
            is_quote: false,
            quoted_author: None,
            quoted_text: None,
            quoted_url: None,
            media_urls: Vec::new(),
            source_browser: Some("edge".to_string()),
            ingested_at: "2026-12-15T00:00:00+09:00".to_string(),
        });
    }
    state.twitter_inbox.ingest_items(items).unwrap();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 10 日分を間髪入れず 10 連続 POST + 同一日の重複連打も混ぜる
    for day_num in 1..=10 {
        let day = format!("2026-12-{day_num:02}");
        let (status, headers, _) = send_form_post(
            &app,
            "/_admin/twitter/generate",
            Some(&cookie),
            &[("csrf_token", &csrf), ("day", &day)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            headers.get(header::LOCATION).unwrap(),
            &format!("/_admin/twitter?queued={day}")
        );
    }

    // 既に処理中・待機中の同日をすぐ連打しても重複投入されず already リダイレクトになる
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/twitter/generate",
        Some(&cookie),
        &[("csrf_token", &csrf), ("day", "2026-12-10")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        loc == "/_admin/twitter?already=2026-12-10" || loc == "/_admin/twitter?queued=2026-12-10"
    );

    // 実行中の管理画面には自動リフレッシュスクリプトと進行中表示が出る
    let (status, admin_running) = send_get(&app, "/_admin/twitter", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    if !state.twitter_jobs.snapshot_active().is_empty() {
        assert!(admin_running.contains("window.location.replace(\"/_admin/twitter\")"));
    }

    // バックグラウンドキューの全 10 件が終わるまで待機
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if state.twitter_jobs.snapshot_active().is_empty()
            && total_calls.load(Ordering::SeqCst) >= 10
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for queued twitter diary jobs"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    assert_eq!(total_calls.load(Ordering::SeqCst), 10);
    assert!(max_in_flight.load(Ordering::SeqCst) <= 3);
    assert!(max_in_flight.load(Ordering::SeqCst) >= 1);

    for day_num in 1..=10 {
        let md_path = content_dir.join(format!("twitter/2026-12-{day_num:02}.md"));
        assert!(md_path.is_file(), "missing {}", md_path.display());
        let text = fs::read_to_string(&md_path).unwrap();
        assert!(text.contains("<details>"));
    }
}

#[tokio::test]
async fn twitter_openkodo_parses_reasoning_and_retries_length_cutoff() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let sample_tweet = crate::twitter::TweetItem {
        id: "7001".to_string(),
        handle: "alice".to_string(),
        text: "今日はコンパイルとテストを通した".to_string(),
        created_at: "2026-12-23T15:00:00+09:00".to_string(),
        url: "https://x.com/alice/status/7001".to_string(),
        is_reply: false,
        is_retweet: false,
        is_quote: false,
        quoted_author: None,
        quoted_text: None,
        quoted_url: None,
        media_urls: Vec::new(),
        source_browser: Some("edge".to_string()),
        ingested_at: "2026-12-23T15:01:00+09:00".to_string(),
    };
    let tweets = vec![sample_tweet];
    let past = crate::twitter::PastDiaryContext::default();
    let client = reqwest::Client::new();

    // 1. 初回 max_tokens=24576 で reasoning_content だけ返り content が空でも、
    //    reasoning_effort=low & max_tokens=32768 の 1 回再試行で <think> 除去しつつ成功すること
    let requests = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let mode = Arc::new(AtomicUsize::new(0));
    let reqs_clone = Arc::clone(&requests);
    let mode_clone = Arc::clone(&mode);

    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let reqs = Arc::clone(&reqs_clone);
            let m = Arc::clone(&mode_clone);
            async move {
                let n = {
                    let mut g = reqs.lock().unwrap();
                    g.push(payload);
                    g.len()
                };
                let cur_mode = m.load(Ordering::SeqCst);
                let json = match (cur_mode, n) {
                    // Case 0: glm-5.3 風 (content: "") -> 再試行で <think> 付き正常応答
                    (0, 1) => serde_json::json!({
                        "choices": [{
                            "finish_reason": "length",
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "reasoning_content": "長い思考過程だけでトークンを使い切った"
                            }
                        }],
                        "usage": {
                            "completion_tokens": 24576,
                            "completion_tokens_details": { "reasoning_tokens": 24576 }
                        }
                    }),
                    (0, _) => serde_json::json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": "<think>表現を整えています</think>\n\nTITLE: 推論リトライ成功\n\n長い思考のあとも再試行で綺麗に日記が書けたよ。"
                            }
                        }]
                    }),
                    // Case 1: deepseek-v4-pro-0813 風 (content キー欠落) -> 再試行で配列パート応答
                    (1, 3) => serde_json::json!({
                        "choices": [{
                            "finish_reason": "length",
                            "message": {
                                "role": "assistant",
                                "reasoning_content": "think only"
                            }
                        }],
                        "usage": {
                            "completion_tokens": 24576,
                            "completion_tokens_details": { "reasoning_tokens": 24576 }
                        }
                    }),
                    (1, _) => serde_json::json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    { "type": "thinking", "text": "内部思考は混ぜない" },
                                    { "type": "text", "text": "TITLE: 配列レスポンス\n\n配列パートから本文だけを抽出できたよ。" }
                                ]
                            }
                        }]
                    }),
                    // Case 2: 再試行でも空のまま -> 原因診断情報付きのエラーになること
                    (2, _) => serde_json::json!({
                        "choices": [{
                            "finish_reason": "length",
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "reasoning_content": "still thinking"
                            }
                        }],
                        "usage": {
                            "completion_tokens": 32768,
                            "completion_tokens_details": { "reasoning_tokens": 32768 }
                        }
                    }),
                    // Case 3: HTTP 200 でも response_error を含む場合は上流エラーとして返すこと
                    _ => serde_json::json!({
                        "choices": [{
                            "finish_reason": "error",
                            "response_error": { "message": "upstream overloaded" },
                            "message": { "role": "assistant", "content": "" }
                        }]
                    }),
                };
                axum::Json(json)
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });
    let base_url = format!("http://{mock_addr}/v1");

    let diary_a = crate::twitter::request_openkodo_summary(
        &client,
        &crate::twitter::OpenKodoSummaryRequest {
            base_url: &base_url,
            api_key: "test-key",
            model: "glm-5.3",
            day: "2026-12-23",
            tweets: &tweets,
            past: &past,
            extra_prompt: "",
            existing_draft: None,
            memory: "",
            existing_tags: "",
        },
    )
    .await
    .unwrap();
    assert_eq!(diary_a.title, "推論リトライ成功");
    assert_eq!(diary_a.body, "長い思考のあとも再試行で綺麗に日記が書けたよ。");
    assert!(!diary_a.body.contains("表現を整えています"));

    mode.store(1, Ordering::SeqCst);
    let diary_b = crate::twitter::request_openkodo_summary(
        &client,
        &crate::twitter::OpenKodoSummaryRequest {
            base_url: &base_url,
            api_key: "test-key",
            model: "deepseek-v4-pro-0813",
            day: "2026-12-23",
            tweets: &tweets,
            past: &past,
            extra_prompt: "",
            existing_draft: None,
            memory: "",
            existing_tags: "",
        },
    )
    .await
    .unwrap();
    assert_eq!(diary_b.title, "配列レスポンス");
    assert_eq!(diary_b.body, "配列パートから本文だけを抽出できたよ。");
    assert!(!diary_b.body.contains("内部思考は混ぜない"));

    {
        let g = requests.lock().unwrap();
        assert_eq!(g.len(), 4);
        assert_eq!(g[0]["max_tokens"], 24576);
        assert!(g[0].get("reasoning_effort").is_none());
        assert_eq!(g[1]["max_tokens"], 32768);
        assert_eq!(g[1]["reasoning_effort"], "low");
        assert_eq!(g[2]["max_tokens"], 24576);
        assert_eq!(g[3]["max_tokens"], 32768);
        assert_eq!(g[3]["reasoning_effort"], "low");
    }

    mode.store(2, Ordering::SeqCst);
    let err_empty = crate::twitter::request_openkodo_summary(
        &client,
        &crate::twitter::OpenKodoSummaryRequest {
            base_url: &base_url,
            api_key: "test-key",
            model: "glm-5.3",
            day: "2026-12-23",
            tweets: &tweets,
            past: &past,
            extra_prompt: "",
            existing_draft: None,
            memory: "",
            existing_tags: "",
        },
    )
    .await
    .unwrap_err();
    assert!(err_empty.contains("finish_reason=length"));
    assert!(err_empty.contains("reasoning_tokens=32768"));
    assert!(err_empty.contains("glm-5.3"));

    mode.store(3, Ordering::SeqCst);
    let err_upstream = crate::twitter::request_openkodo_summary(
        &client,
        &crate::twitter::OpenKodoSummaryRequest {
            base_url: &base_url,
            api_key: "test-key",
            model: "glm-5.3",
            day: "2026-12-23",
            tweets: &tweets,
            past: &past,
            extra_prompt: "",
            existing_draft: None,
            memory: "",
            existing_tags: "",
        },
    )
    .await
    .unwrap_err();
    assert!(err_upstream.contains("upstream overloaded"));
}

#[tokio::test]
async fn twitter_multimodal_images_and_text_fallback_work() {
    use axum::response::IntoResponse;

    let ((app, _guard, _), state) = setup_test_app_with_twitter(
        true,
        Some("img-token"),
        Some("https://api.openkodo.dev/v1"),
        Some("img-openkodo-key"),
    );

    let mut cfg = state.twitter_config.get();
    cfg.handles = vec!["alice_dev".to_string()];
    state.twitter_config.save(cfg).unwrap();

    // 1. テキストが空でも有効な HTTPS 画像があれば取り込まれ、http:// や不正 URL は弾かれる
    let payload1 = serde_json::json!({
        "browser": "edge",
        "tweets": [
            {
                "id": "8101",
                "handle": "alice_dev",
                "text": "",
                "created_at": "2026-12-24T12:00:00+09:00",
                "media_urls": [
                    "https://pbs.twimg.com/media/photo_only.jpg?format=jpg&name=small",
                    "http://insecure.example.com/bad.jpg",
                    "https://pbs.twimg.com/media/photo_only.jpg?format=jpg&name=small"
                ]
            },
            {
                "id": "8102",
                "handle": "alice_dev",
                "text": "あとで画像付きで再送するテスト",
                "created_at": "2026-12-24T13:00:00+09:00",
                "media_urls": []
            }
        ]
    });
    let (status, _, body1) = send_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/_api/twitter/ingest")
            .header(header::AUTHORIZATION, "Bearer img-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload1.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json1: serde_json::Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(json1["accepted"], 2);

    // 2. 既存 ID に対して後から画像 URL 付きで再送すると、duplicates 扱いのまま media_urls だけ補完される
    let payload2 = serde_json::json!({
        "browser": "firefox",
        "tweets": [
            {
                "id": "8102",
                "handle": "alice_dev",
                "text": "あとで画像付きで再送するテスト",
                "created_at": "2026-12-24T13:00:00+09:00",
                "media_urls": ["https://pbs.twimg.com/media/backfilled.png"]
            }
        ]
    });
    let (status, _, body2) = send_request(
        &app,
        Request::builder()
            .method("POST")
            .uri("/_api/twitter/ingest")
            .header(header::AUTHORIZATION, "Bearer img-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload2.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(json2["accepted"], 0);
    assert_eq!(json2["duplicates"], 1);

    let stored = state.twitter_inbox.snapshot().tweets;
    assert_eq!(stored.len(), 2);
    assert_eq!(
        stored[0].media_urls,
        vec!["https://pbs.twimg.com/media/photo_only.jpg?format=jpg&name=small"]
    );
    assert_eq!(
        stored[1].media_urls,
        vec!["https://pbs.twimg.com/media/backfilled.png"]
    );

    // 3. マルチモーダル配列と、画像 URL が 400 で弾かれた際のテキストのみフォールバックを検証
    let requests = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let reqs_clone = Arc::clone(&requests);
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let reqs = Arc::clone(&reqs_clone);
            async move {
                let is_multimodal = payload["messages"][1]["content"].is_array();
                reqs.lock().unwrap().push(payload);
                if is_multimodal {
                    (
                        StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!({
                            "error": { "code": "invalid_request", "message": "broken image url" }
                        })),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "choices": [{
                                "finish_reason": "stop",
                                "message": {
                                    "content": "TITLE: フォールバック成功\n\n画像が読めない時はテキストだけでちゃんと書けたよ。"
                                }
                            }]
                        })),
                    )
                        .into_response()
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let client = reqwest::Client::new();
    let past = crate::twitter::PastDiaryContext::default();
    let diary = crate::twitter::request_openkodo_summary(
        &client,
        &crate::twitter::OpenKodoSummaryRequest {
            base_url: &mock_base,
            api_key: "test-key",
            model: "deepseek-v4.1-flash-1214",
            day: "2026-12-24",
            tweets: &stored,
            past: &past,
            extra_prompt: "",
            existing_draft: None,
            memory: "",
            existing_tags: "",
        },
    )
    .await
    .unwrap();
    assert_eq!(diary.title, "フォールバック成功");
    assert_eq!(diary.body, "画像が読めない時はテキストだけでちゃんと書けたよ。");

    let reqs = requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let first_parts = reqs[0]["messages"][1]["content"].as_array().unwrap();
    assert_eq!(first_parts[0]["type"], "text");
    assert!(first_parts[0]["text"].as_str().unwrap().contains("（画像のみの投稿）"));
    assert_eq!(first_parts[1]["type"], "image_url");
    assert_eq!(
        first_parts[1]["image_url"]["url"],
        "https://pbs.twimg.com/media/photo_only.jpg?format=jpg&name=small"
    );
    assert_eq!(first_parts[2]["type"], "text");
    assert_eq!(first_parts[3]["type"], "image_url");
    assert_eq!(
        first_parts[3]["image_url"]["url"],
        "https://pbs.twimg.com/media/backfilled.png"
    );
    assert!(reqs[1]["messages"][1]["content"].is_string());
}

#[tokio::test]
async fn twitter_incremental_regeneration_preserves_existing_draft_when_tweets_grow() {
    let requests = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let reqs_clone = Arc::clone(&requests);

    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let reqs = Arc::clone(&reqs_clone);
            async move {
                let n = {
                    let mut g = reqs.lock().unwrap();
                    g.push(payload);
                    g.len()
                };
                let content = match n {
                    1 => "TITLE: 朝からプリン作り\n\n朝からバケツプリンを作ろうとしてて微笑ましかったよ。",
                    2 => "TITLE: 朝からプリン作り\n\n朝からバケツプリンを作ろうとしてて微笑ましかったよ。\n\n夜は夜でラーメン大盛りまで食べてご機嫌だったみたい。",
                    _ => "TITLE: 一新タイトル\n\n同件数でのやり直し時は新しく書き直すよ。",
                };
                axum::Json(serde_json::json!({
                    "choices": [{
                        "finish_reason": "stop",
                        "message": { "content": content }
                    }]
                }))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((_app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("inc-token"),
        Some(&mock_base),
        Some("inc-key"),
    );

    let client = reqwest::Client::new();

    // 1. 締切前に 1 件だけで初回生成（まだ既存記事は無い）
    state
        .twitter_inbox
        .ingest_items(vec![crate::twitter::TweetItem {
            id: "9501".to_string(),
            handle: "alice_dev".to_string(),
            text: "朝からバケツプリン作ってる".to_string(),
            created_at: "2026-12-28T10:00:00+09:00".to_string(),
            url: "https://x.com/alice_dev/status/9501".to_string(),
            is_reply: false,
            is_retweet: false,
            is_quote: false,
            quoted_author: None,
            quoted_text: None,
            quoted_url: None,
            media_urls: Vec::new(),
            source_browser: Some("edge".to_string()),
            ingested_at: "2026-12-28T10:01:00+09:00".to_string(),
        }])
        .unwrap();

    let first_info = crate::twitter::summarize_and_write_day(&state, &client, "2026-12-28")
        .await
        .unwrap();
    assert_eq!(first_info.tweet_count, 1);

    // 2. その後ツイートが追加されて取得数更新 (1 -> 2) した状態で再生成すると、
    //    元の記事タイトル・本文が「既存の下書き」として渡され、新着だけが [追加分] 扱いになること
    state
        .twitter_inbox
        .ingest_items(vec![crate::twitter::TweetItem {
            id: "9502".to_string(),
            handle: "alice_dev".to_string(),
            text: "夜はラーメン大盛り食べた".to_string(),
            created_at: "2026-12-28T23:30:00+09:00".to_string(),
            url: "https://x.com/alice_dev/status/9502".to_string(),
            is_reply: false,
            is_retweet: false,
            is_quote: false,
            quoted_author: None,
            quoted_text: None,
            quoted_url: None,
            media_urls: Vec::new(),
            source_browser: Some("firefox".to_string()),
            ingested_at: "2026-12-28T23:31:00+09:00".to_string(),
        }])
        .unwrap();

    let second_info = crate::twitter::summarize_and_write_day(&state, &client, "2026-12-28")
        .await
        .unwrap();
    assert_eq!(second_info.tweet_count, 2);

    let updated_md = fs::read_to_string(content_dir.join("twitter/2026-12-28.md")).unwrap();
    assert!(updated_md.contains("夜は夜でラーメン大盛りまで食べてご機嫌だったみたい。"));
    assert!(updated_md.contains("https://x.com/alice_dev/status/9502"));

    // 3. 取得件数が変わらないまま手動再生成した場合は既存下書き縛りを外して新規生成できること
    let third_info = crate::twitter::summarize_and_write_day(&state, &client, "2026-12-28")
        .await
        .unwrap();
    assert_eq!(third_info.tweet_count, 2);

    let reqs = requests.lock().unwrap();
    assert_eq!(reqs.len(), 3);

    let sys1 = reqs[0]["messages"][0]["content"].as_str().unwrap();
    let usr1 = reqs[0]["messages"][1]["content"].as_str().unwrap();
    assert!(!sys1.contains("既存記事の追記・更新ルール"));
    assert!(!usr1.contains("既存タイトル:"));

    let sys2 = reqs[1]["messages"][0]["content"].as_str().unwrap();
    let usr2 = reqs[1]["messages"][1]["content"].as_str().unwrap();
    assert!(sys2.contains("既存記事の追記・更新ルール"));
    assert!(usr2.contains("既存タイトル: 朝からプリン作り"));
    assert!(usr2.contains("朝からバケツプリンを作ろうとしてて微笑ましかったよ。"));
    assert!(usr2.contains("うち今回の追加分: 1件"));
    assert!(usr2.contains("[10:00] @alice_dev [既出]"));
    assert!(usr2.contains("[23:30] @alice_dev [追加分]"));

    let sys3 = reqs[2]["messages"][0]["content"].as_str().unwrap();
    let usr3 = reqs[2]["messages"][1]["content"].as_str().unwrap();
    assert!(!sys3.contains("既存記事の追記・更新ルール"));
    assert!(!usr3.contains("既存タイトル:"));
}

#[tokio::test]
async fn youtube_and_nicovideo_embeds_work_and_block_unsafe_urls() {
    let pages: Vec<PageSummary> = Vec::new();
    let ctx = WidgetContext {
        pages: &pages,
        calendar_ym: None,
    };

    let md = "\
# 動画埋め込みテスト

{{youtube:dQw4w9WgXcQ}}

{{youtube:https://www.youtube.com/watch?v=abcdefghijk&t=1m30s}}

{{youtube:https://youtu.be/9bZkp7q19f0?t=45}}

{{youtube:https://www.youtube.com/shorts/12345678901}}

{{nicovideo:sm9}}

{{nico:https://www.nicovideo.jp/watch/SO12345678?from=75}}

{{nicovideo:https://nico.ms/nm42}}

{{youtube:javascript:alert(1)}}

{{youtube:https://evil.example.com/watch?v=dQw4w9WgXcQ}}

{{nicovideo:https://evil.example.com/watch/sm9}}

```
{{youtube:dQw4w9WgXcQ}}
{{nicovideo:sm9}}
```
";

    let html = render_markdown_with_widgets(md, &ctx);

    // YouTube 埋め込み: Bare ID / watch?v=&t= / youtu.be / shorts すべて iframe 化＋Error 153 対策付き
    assert!(html.contains("<div class=\"video-embed video-embed-youtube\">"));
    assert!(html.contains("src=\"https://www.youtube.com/embed/dQw4w9WgXcQ?rel=0\""));
    assert!(html.contains("src=\"https://www.youtube.com/embed/abcdefghijk?start=90&rel=0\""));
    assert!(html.contains("src=\"https://www.youtube.com/embed/9bZkp7q19f0?start=45&rel=0\""));
    assert!(html.contains("src=\"https://www.youtube.com/embed/12345678901?rel=0\""));
    assert!(html.contains("referrerpolicy=\"strict-origin-when-cross-origin\""));

    // ニコニコ動画埋め込み: sm9 / 大文字 so... + from= / nico.ms / {{nico:...}} 短縮エイリアス
    assert!(html.contains("<div class=\"video-embed video-embed-nicovideo\">"));
    assert!(html.contains("src=\"https://embed.nicovideo.jp/watch/sm9\""));
    assert!(html.contains("src=\"https://embed.nicovideo.jp/watch/so12345678?from=75\""));
    assert!(html.contains("src=\"https://embed.nicovideo.jp/watch/nm42\""));

    // 不正URL・別ドメイン・JavaScriptスキームは iframe 化されずテキストのまま安全に残る
    assert_eq!(html.matches("<iframe ").count(), 7);
    assert!(!html.contains("src=\"https://evil.example.com"));
    assert!(!html.contains("src=\"javascript:"));
    assert!(html.contains("{{youtube:javascript:alert(1)}}"));
    assert!(html.contains("{{youtube:https://evil.example.com/watch?v=dQw4w9WgXcQ}}"));
    assert!(html.contains("{{nicovideo:https://evil.example.com/watch/sm9}}"));

    // コードブロック内は展開されない
    assert!(html.contains("<code>{{youtube:dQw4w9WgXcQ}}\n{{nicovideo:sm9}}\n</code>"));

    // エディタ画面にも動画埋め込み入力欄と説明が出る
    let (app, _guard, _) = setup_test_app(true);
    let (cookie, _) = login_and_get_cookie_and_csrf(&app).await;
    let (status, diary_html) = send_get(&app, "/_admin/diary", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(diary_html.contains("class='editor-video-input'"));
    assert!(diary_html.contains("class='editor-video-btn'"));
    let (status, new_html) = send_get(&app, "/_admin/new", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(new_html.contains("class='editor-video-input'"));
    assert!(new_html.contains("youtube:URLまたはID"));
}

async fn send_comment_post_with_ip(
    app: &Router,
    cookie: Option<&str>,
    ip: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, String) {
    let body_str = fields
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder()
        .method("POST")
        .uri("/_comments/post")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-real-ip", ip);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    send_request(app, builder.body(Body::from(body_str)).unwrap()).await
}

#[tokio::test]
async fn comments_one_level_reply_ai_spam_yui_autoreply_and_smtp_work() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // 1. ローカルモック OpenKodo（スパム判定＋Twitter 日記向けゆい自動返信）
    let ai_calls = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let ai_calls_clone = Arc::clone(&ai_calls);
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let calls = Arc::clone(&ai_calls_clone);
            async move {
                let sys = payload["messages"][0]["content"].as_str().unwrap_or("").to_string();
                let usr = payload["messages"][1]["content"].as_str().unwrap_or("").to_string();
                calls.lock().unwrap().push(payload);
                if sys.contains("スパム判定器") {
                    let is_spam = usr.contains("casino-bonus.example");
                    let reason = if is_spam { "カジノ宣伝スパム" } else { "" };
                    axum::Json(serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": serde_json::json!({ "is_spam": is_spam, "reason": reason }).to_string()
                            }
                        }]
                    }))
                } else {
                    axum::Json(serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": "バケツプリンまで読んでくれてありがと！お兄ちゃん本当に無茶ばっかりなんだから……。"
                            }
                        }]
                    }))
                }
            }
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("cmt-token"),
        Some(&mock_base),
        Some("cmt-openkodo-key"),
    );

    // Twitter 日記ページを用意
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-28.md"),
        "# 2026-12-28「バケツプリンの日」\n<!-- tags: twitter-diary -->\n\n## ゆいの日記\n\n今日はお兄ちゃんが朝からバケツプリンを作ってたんだよ！\n\n## ツイートログ\n\n- ダミー\n",
    )
    .unwrap();

    // トップページにはコメント欄が出ない
    let (status, index_html) = send_get(&app, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!index_html.contains("id=\"comments\""));

    // 2. スパム URL は AI 判定で弾かれ、暴言コメントや XSS 文字列はそのまま通してエスケープ表示される
    let (status, headers, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.10",
        &[
            ("slug", "about"),
            ("author", "bot"),
            ("body", "Win big at https://casino-bonus.example!"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/about.html?comment_err=spam#comment-form"
    );
    assert_eq!(state.comments.snapshot().blocked_spam.len(), 1);

    // ハニーポット入力は AI を呼ばず即ブロック
    let calls_before_hp = ai_calls.lock().unwrap().len();
    let (status, headers, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.11",
        &[
            ("slug", "about"),
            ("author", "hpbot"),
            ("body", "hello"),
            ("website", "https://spam.invalid"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/about.html?comment_err=spam#comment-form"
    );
    assert_eq!(ai_calls.lock().unwrap().len(), calls_before_hp);

    // 暴言＋HTML タグは弾かれずに通り、完全プレーンテキスト化される
    let (status, headers, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.12",
        &[
            ("slug", "about"),
            ("author", "通りすがり"),
            ("body", "ばーか！<script>alert(1)</script>\n2行目"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/about.html?comment=ok#comments"
    );

    // 3. 返信の多段ネストは常に 1 段（ルート #1 直下）へ平坦化される
    let (status, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.13",
        &[("slug", "about"), ("parent_id", "1"), ("author", "A"), ("body", "返信1")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.14",
        &[("slug", "about"), ("parent_id", "2"), ("author", "B"), ("body", "子への返信でも1段")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let about_comments = state.comments.list_for_slug("about");
    assert_eq!(about_comments.len(), 3);
    assert_eq!(about_comments[0].parent_id, None);
    assert_eq!(about_comments[1].parent_id, Some(1));
    assert_eq!(about_comments[1].reply_to_id, Some(1));
    assert_eq!(about_comments[2].parent_id, Some(1));
    assert_eq!(about_comments[2].reply_to_id, Some(2));

    let (status, about_html) = send_get(&app, "/about.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(about_html.contains("コメント（3件）"));
    assert!(!about_html.contains("<script>alert(1)</script>"));
    assert!(about_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;<br>\n2行目"));
    assert_eq!(about_html.matches("class=\"comment-replies\"").count(), 1);
    assert!(about_html.contains("&gt;&gt;#2 A"));
    assert!(!about_html.contains("203.0.113.12"));
    assert!(!about_html.contains("203.0.113.10"));
    assert!(about_html.contains("localStorage.getItem(AUTHOR_KEY)"));
    assert!(about_html.contains("localStorage.setItem(AUTHOR_KEY, val)"));
    let comment_date_start = about_html.find("<span class=\"comment-date\">").unwrap() + "<span class=\"comment-date\">".len();
    let comment_date_end = about_html[comment_date_start..].find("</span>").unwrap() + comment_date_start;
    let date_str = &about_html[comment_date_start..comment_date_end];
    assert_eq!(date_str.len(), "2026-12-28 00:00:00".len(), "unexpected comment date format: {date_str}");
    assert_eq!(date_str.bytes().filter(|&b| b == b':').count(), 2, "expected HH:MM:SS in {date_str}");

    // 4. Twitter 日記にコメントすると裏でゆいの自動返信が 1 段返信として付く
    let (status, headers, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.20",
        &[
            ("slug", "twitter/2026-12-28"),
            ("author", "読者"),
            ("body", "バケツプリン面白そう！"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/twitter/2026-12-28.html?comment=ok_ai#comments"
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if state.comments.list_for_slug("twitter/2026-12-28").len() >= 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for yui auto-reply");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let tw_comments = state.comments.list_for_slug("twitter/2026-12-28");
    assert_eq!(tw_comments.len(), 2);
    // 記事ごとに独立採番されるため、`about` に #1〜#3 があっても別記事は #1 から始まる
    assert_eq!(tw_comments[0].id, 1);
    assert_eq!(tw_comments[1].id, 2);
    assert!(!tw_comments[0].is_ai_reply);
    assert!(tw_comments[1].is_ai_reply);
    assert_eq!(tw_comments[1].author, "ゆい");
    assert_eq!(tw_comments[1].parent_id, Some(tw_comments[0].id));
    assert!(tw_comments[1].body.contains("バケツプリン"));

    // ゆい自動返信は `ゆい★AI` として表示され、なりすまし入力 `ゆい★AI` は `ゆい☆AI` になる
    let (status, tw_html) = send_get(&app, "/twitter/2026-12-28.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(tw_html.contains("<strong class=\"comment-author\">ゆい</strong><span class=\"comment-ai-badge\">★AI</span>"));
    assert!(!tw_html.contains("[AI自動返信]"));
    let yui_id = tw_comments[1].id;
    let (st, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "203.0.113.21",
        &[
            ("slug", "twitter/2026-12-28"),
            ("parent_id", &yui_id.to_string()),
            ("author", "ゆい★AI"),
            ("body", "ゆいに返信テスト"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (status, tw_html_after) = send_get(&app, "/twitter/2026-12-28.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(tw_html_after.contains(&format!("&gt;&gt;#{yui_id} ゆい★AI")));
    assert!(tw_html_after.contains("ゆい☆AI"));

    // 返信コメントに対するゆい自動返信プロンプトに `返信先: #N` と元コメント本文が渡ることを確認
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if state.comments.list_for_slug("twitter/2026-12-28").len() >= 4 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for threaded yui auto-reply");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(ai_calls.lock().unwrap().iter().any(|p| {
        let u = p["messages"][1]["content"].as_str().unwrap_or("");
        u.contains("コメント番号: #3")
            && u.contains("返信先: #2 ゆい★AI")
            && u.contains("返信先コメント本文:")
            && u.contains("(>>#1 読者 への返信)")
    }));

    // 5. 通常日記以外へのコメントに対する SMTP 通知メール（ヘッダインジェクション除去確認付き）
    let smtp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let captured_mail = Arc::new(std::sync::Mutex::new(String::new()));
    let mail_clone = Arc::clone(&captured_mail);
    tokio::spawn(async move {
        let Ok((stream, _)) = smtp_listener.accept().await else {
            return;
        };
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let _ = w.write_all(b"220 mock.local ESMTP\r\n").await;
        let mut in_data = false;
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            if in_data {
                if line == ".\r\n" || line == ".\n" {
                    in_data = false;
                    let _ = w.write_all(b"250 OK\r\n").await;
                } else {
                    mail_clone.lock().unwrap().push_str(&line);
                }
            } else {
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    let _ = w.write_all(b"250-mock.local\r\n250 OK\r\n").await;
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    let _ = w.write_all(b"250 OK\r\n").await;
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    let _ = w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await;
                } else if upper.starts_with("QUIT") {
                    let _ = w.write_all(b"221 Bye\r\n").await;
                    break;
                } else {
                    let _ = w.write_all(b"250 OK\r\n").await;
                }
            }
            line.clear();
        }
    });

    assert_eq!(sanitize_header_line("abc\r\nBcc: evil@example.com"), "abc Bcc: evil@example.com");
    let smtp_cfg = SmtpNotifyConfig {
        host: Some("127.0.0.1".to_string()),
        port: smtp_addr.port(),
        user: None,
        pass: None,
        from: Some("noreply@example.com".to_string()),
        to: Some("owner@example.com".to_string()),
        tls: Some(SmtpTlsMode::Plain),
        site_base_url: Some("https://standard-dev.uk".to_string()),
    };
    send_comment_notification_email(&smtp_cfg, "記事\r\nInjected", &about_comments[0])
        .await
        .unwrap();
    let sent_raw = captured_mail.lock().unwrap().clone();
    let (mail_headers, mail_body) = sent_raw.split_once("\r\n\r\n").unwrap_or((&sent_raw, ""));
    let decoded_body = if mail_headers.to_ascii_lowercase().contains("content-transfer-encoding: base64") {
        let compact: Vec<u8> = mail_body
            .bytes()
            .filter(|b| !matches!(b, b'\r' | b'\n' | b' '))
            .collect();
        let val = |b: u8| -> Option<u32> {
            match b {
                b'A'..=b'Z' => Some((b - b'A') as u32),
                b'a'..=b'z' => Some((b - b'a' + 26) as u32),
                b'0'..=b'9' => Some((b - b'0' + 52) as u32),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let mut out = Vec::new();
        for chunk in compact.chunks(4) {
            let mut bits = 0u32;
            let mut count = 0usize;
            for &b in chunk {
                if b == b'=' {
                    break;
                }
                if let Some(v) = val(b) {
                    bits = (bits << 6) | v;
                    count += 1;
                }
            }
            if count >= 2 {
                let shift = (count - 2) * 6 + 4;
                out.push(((bits >> shift) & 0xff) as u8);
            }
            if count >= 3 {
                let shift = (count - 3) * 6 + 2;
                out.push(((bits >> shift) & 0xff) as u8);
            }
            if count == 4 {
                out.push((bits & 0xff) as u8);
            }
        }
        String::from_utf8(out).unwrap()
    } else {
        mail_body.to_string()
    };
    assert!(decoded_body.contains("https://standard-dev.uk/about.html#comment-1"));
    assert!(decoded_body.contains("通りすがり"));
    assert!(mail_headers.contains("noreply@example.com"));
    assert!(mail_headers.contains("owner@example.com"));
    assert!(!mail_headers.contains("\r\nInjected:"));

    // 6. 管理画面 /_admin/comments で一覧・スパム履歴確認・ルート削除で返信も削除される
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    let (status, admin_html) = send_get(&app, "/_admin/comments", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_html.contains("通りすがり"));
    assert!(admin_html.contains("<th>IP</th>"));
    assert!(admin_html.contains("<code>203.0.113.12</code>"));
    assert!(admin_html.contains("<code>203.0.113.10</code>"));
    assert!(admin_html.contains("<code>203.0.113.11</code>"));
    assert!(admin_html.contains("<small>AI</small>"));
    assert!(admin_html.contains("カジノ宣伝スパム"));
    assert!(admin_html.contains("/_admin/comments/spam/approve"));
    assert!(admin_html.contains("承認して公開"));

    // 誤判定スパムを手動再承認すると公開コメントとして復元され、別履歴は削除できる
    let spam_entries = state.comments.snapshot().blocked_spam;
    assert_eq!(spam_entries.len(), 2);
    let ai_spam_id = spam_entries
        .iter()
        .find(|b| b.reason.contains("カジノ"))
        .unwrap()
        .id;
    let hp_spam_id = spam_entries
        .iter()
        .find(|b| b.reason.contains("ハニーポット"))
        .unwrap()
        .id;
    let (st, _, _) = send_form_post(
        &app,
        "/_admin/comments/spam/approve",
        Some(&cookie),
        &[("csrf_token", "bad"), ("id", &ai_spam_id.to_string())],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, hdrs, _) = send_form_post(
        &app,
        "/_admin/comments/spam/approve",
        Some(&cookie),
        &[("csrf_token", &csrf), ("id", &ai_spam_id.to_string())],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/_admin/comments?approved=1");
    assert!(
        state
            .comments
            .list_for_slug("about")
            .iter()
            .any(|c| c.author == "bot" && c.body.contains("casino-bonus.example"))
    );

    let (st, hdrs, _) = send_form_post(
        &app,
        "/_admin/comments/spam/delete",
        Some(&cookie),
        &[("csrf_token", &csrf), ("id", &hp_spam_id.to_string())],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/_admin/comments?spam_deleted=1");
    assert!(state.comments.snapshot().blocked_spam.is_empty());

    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/comments/delete",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("slug", "about"),
            ("id", "1"),
            ("return_to", "/_admin/comments?deleted=1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/_admin/comments?deleted=1"
    );
    // ルート #1 とその返信 #2/#3 は削除され、別ルートで再承認した #4 (bot) だけが残る
    let remaining_about = state.comments.list_for_slug("about");
    assert_eq!(remaining_about.len(), 1);
    assert_eq!(remaining_about[0].author, "bot");

    // 7. 同一 IP からの連投レート制限
    for i in 0..8 {
        let (st, hdrs, _) = send_comment_post_with_ip(
            &app,
            None,
            "198.51.100.77",
            &[("slug", "about"), ("author", "連投"), ("body", &format!("msg {i}"))],
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(
            hdrs.get(header::LOCATION).unwrap(),
            "/about.html?comment=ok#comments"
        );
    }
    let (st, hdrs, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.77",
        &[("slug", "about"), ("author", "連投"), ("body", "blocked")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(
        hdrs.get(header::LOCATION).unwrap(),
        "/about.html?comment_err=rate#comment-form"
    );
}

#[tokio::test]
async fn comments_tripcode_anti_spoof_and_admin_cap_work() {
    // 1. パース・決定性・なりすまし防止・管理者キャップの単体テスト
    let t1 = compute_tripcode("mysecret");
    let t2 = compute_tripcode("mysecret");
    let t3 = compute_tripcode("otherkey");
    assert_eq!(t1, t2);
    assert_ne!(t1, t3);
    assert_eq!(t1.len(), 10);
    assert!(
        t1.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
    );

    let spoofed = parse_comment_author_and_trip("偽物★管理者◆abc123", None);
    assert_eq!(spoofed.name, "偽物☆管理者◇abc123");
    assert_eq!(spoofed.trip, None);
    assert!(!spoofed.is_admin_cap);

    let empty_key = parse_comment_author_and_trip("名無し候補#   ", None);
    assert_eq!(empty_key.name, "名無し候補");
    assert_eq!(empty_key.trip, None);
    assert!(!empty_key.is_admin_cap);

    let empty_name = parse_comment_author_and_trip("#mysecret", None);
    assert_eq!(empty_name.name, "名無し");
    assert_eq!(empty_name.trip.as_deref(), Some(t1.as_str()));
    assert!(!empty_name.is_admin_cap);

    let multi_hash = parse_comment_author_and_trip("読者#a#b", None);
    assert_eq!(multi_hash.name, "読者");
    assert_eq!(multi_hash.trip.as_deref(), Some(compute_tripcode("a#b").as_str()));

    let admin_key = "super-admin-trip-secret-key-2026";
    let admin_hash = hash_trip_key(admin_key);
    let cap = parse_comment_author_and_trip(&format!("standard#{admin_key}"), Some(&admin_hash));
    assert_eq!(cap.name, "standard");
    assert_eq!(cap.trip, None);
    assert!(cap.is_admin_cap);
    assert_eq!(format_author_plain(&cap.name, cap.trip.as_deref(), cap.is_admin_cap), "standard★管理者");
    assert_eq!(
        format_author_plain("読者", Some(t1.as_str()), false),
        format!("読者◆{t1}")
    );

    // 2. HTTP テスト（モック OpenKodo でスパム判定入力とゆい自動返信プロンプトも検証）
    let ai_users = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let ai_users_clone = Arc::clone(&ai_users);
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let users = Arc::clone(&ai_users_clone);
            async move {
                let sys = payload["messages"][0]["content"].as_str().unwrap_or("").to_string();
                let usr = payload["messages"][1]["content"].as_str().unwrap_or("").to_string();
                users.lock().unwrap().push(usr.clone());
                if sys.contains("スパム判定器") {
                    let is_spam = usr.contains("casino-bonus.example");
                    axum::Json(serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": serde_json::json!({ "is_spam": is_spam, "reason": "spam" }).to_string()
                            }
                        }]
                    }))
                } else {
                    axum::Json(serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": "お兄ちゃん本人がコメントしに来るとか、べ、別に嬉しくなんかないんだからね！"
                            }
                        }]
                    }))
                }
            }
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("trip-token"),
        Some(&mock_base),
        Some("trip-openkodo-key"),
    );
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-29.md"),
        "# 2026-12-29「トリップの日」\n<!-- tags: twitter-diary -->\n\n## ゆいの日記\n\n今日はトリップ機能を試してたみたいだよ。\n\n## ツイートログ\n\n- ダミー\n",
    )
    .unwrap();

    // 未ログイン・CSRF 不正は管理者トリップ保存を拒否する
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/comments/trip",
        None,
        &[("csrf_token", "bad"), ("admin_trip_key", admin_key)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/_admin/login");

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    let (status, _, _) = send_form_post(
        &app,
        "/_admin/comments/trip",
        Some(&cookie),
        &[("csrf_token", "wrong-csrf"), ("admin_trip_key", admin_key)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 正常保存すると SHA-256 ハッシュのみが data/comments.json に保存される（生キーは残らない）
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/comments/trip",
        Some(&cookie),
        &[("csrf_token", &csrf), ("admin_trip_key", admin_key)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/_admin/comments?trip_saved=1"
    );
    let comments_json_path = guard.path().join("data/comments.json");
    let raw_json_after_save = fs::read_to_string(&comments_json_path).unwrap();
    assert!(raw_json_after_save.contains(&admin_hash));
    assert!(!raw_json_after_save.contains(admin_key));

    // 一般読者のトリップ付きコメント（生キーは JSON・HTML・data-author・AI 入力のどれにも漏れない）
    let (status, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.10",
        &[("slug", "about"), ("author", "読者#mysecret"), ("body", "テスト本文")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        ai_users
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains(&format!("読者◆{t1}")) && !u.contains("mysecret"))
    );

    // なりすまし記号付きコメント（# なし）
    let (status, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.11",
        &[
            ("slug", "about"),
            ("author", "偽物★管理者◆abc123"),
            ("body", "なりすましテスト"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 同一 IP のレート制限を使い切ってから、未ログインのまま管理者トリップで投稿 → スパム判定もレート制限もバイパス
    for i in 0..8 {
        let (st, hdrs, _) = send_comment_post_with_ip(
            &app,
            None,
            "198.51.100.55",
            &[("slug", "about"), ("author", "一般"), ("body", &format!("spam-fill {i}"))],
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/about.html?comment=ok#comments");
    }
    let (st, hdrs, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.55",
        &[("slug", "about"), ("author", "一般"), ("body", "blocked")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/about.html?comment_err=rate#comment-form");

    let ai_calls_before_admin = ai_users.lock().unwrap().len();
    let (st, hdrs, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.55",
        &[
            ("slug", "about"),
            ("author", &format!("standard#{admin_key}")),
            ("body", "管理人の確認投稿 https://casino-bonus.example"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/about.html?comment=ok#comments");
    assert_eq!(ai_users.lock().unwrap().len(), ai_calls_before_admin);

    let about_comments = state.comments.list_for_slug("about");
    let admin_comment = about_comments.last().unwrap();
    assert!(admin_comment.is_admin_cap);
    assert_eq!(admin_comment.trip, None);
    let admin_comment_id = admin_comment.id;

    // 管理者キャップコメントへの返信は `>>#ID standard★管理者` と表示される
    let (st, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.56",
        &[
            ("slug", "about"),
            ("parent_id", &admin_comment_id.to_string()),
            ("author", "返信者"),
            ("body", "おつかれさま"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let (status, about_html) = send_get(&app, "/about.html", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(about_html.contains(&format!("</strong><span class=\"comment-trip\">◆{t1}</span>")));
    assert!(about_html.contains("</strong><span class=\"comment-cap\">★管理者</span>"));
    assert!(about_html.contains("偽物☆管理者◇abc123"));
    assert!(about_html.contains(&format!("&gt;&gt;#{admin_comment_id} standard★管理者")));
    assert!(!about_html.contains("mysecret"));
    assert!(!about_html.contains(admin_key));
    assert!(!about_html.contains("data-author=\"読者#"));
    assert!(!about_html.contains("data-author=\"standard#"));
    assert!(!about_html.contains("198.51.100.55"));

    // Twitter 日記で管理者トリップ投稿すると、ゆいの自動返信プロンプトに「お兄ちゃん本人！」が渡り生キーは渡らない
    let (st, hdrs, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.57",
        &[
            ("slug", "twitter/2026-12-29"),
            ("author", &format!("お兄ちゃん#{admin_key}")),
            ("body", "どうだった？"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(
        hdrs.get(header::LOCATION).unwrap(),
        "/twitter/2026-12-29.html?comment=ok_ai#comments"
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if state.comments.list_for_slug("twitter/2026-12-29").len() >= 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for yui auto-reply");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        ai_users
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains("お兄ちゃん★管理者（お兄ちゃん本人！）") && !u.contains(admin_key))
    );

    let raw_json_final = fs::read_to_string(&comments_json_path).unwrap();
    assert!(!raw_json_final.contains("mysecret"));
    assert!(!raw_json_final.contains(admin_key));

    // 管理者トリップを空欄保存するとクリアされ、同じ鍵でも通常トリップに戻る
    let (status, headers, _) = send_form_post(
        &app,
        "/_admin/comments/trip",
        Some(&cookie),
        &[("csrf_token", &csrf), ("admin_trip_key", "")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/_admin/comments?trip_saved=1"
    );
    assert_eq!(state.comments.effective_admin_trip_sha256(), None);

    let (st, _, _) = send_comment_post_with_ip(
        &app,
        None,
        "198.51.100.58",
        &[
            ("slug", "about"),
            ("author", &format!("standard#{admin_key}")),
            ("body", "クリア後"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let last_after_clear = state.comments.list_for_slug("about").pop().unwrap();
    assert!(!last_after_clear.is_admin_cap);
    assert_eq!(
        last_after_clear.trip.as_deref(),
        Some(compute_tripcode(admin_key).as_str())
    );
}

#[tokio::test]
async fn twitter_archive_import_chunk_and_generate_batch_work() {
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            axum::Json(serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "タイトル: アーカイブの日\n\n今日は過去のツイートを振り返ったよ！"
                    }
                }]
            }))
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("arch-token"),
        Some(&mock_base),
        Some("arch-openkodo-key"),
    );

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;

    // 1. 管理画面にインポート UI が出力される
    let (status, admin_html) = send_get(&app, "/_admin/twitter", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_html.contains("id=\"tw-archive-importer\""));
    assert!(admin_html.contains("id=\"tw-imp-run\""));
    assert!(admin_html.contains("id=\"tw-imp-gen-only\""));
    assert!(admin_html.contains("function parseTweetsJs"));

    let post_json = |uri: &'static str, ck: Option<&str>, body: serde_json::Value| {
        let mut b = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = ck {
            b = b.header(header::COOKIE, c);
        }
        send_request(&app, b.body(Body::from(body.to_string())).unwrap())
    };

    // 2. 未ログイン・CSRF 不正・対象ハンドル未登録の防御
    let (st, _, _) = post_json(
        "/_admin/twitter/import-chunk",
        None,
        serde_json::json!({ "csrf_token": "x", "tweets": [] }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = post_json(
        "/_admin/twitter/import-chunk",
        Some(&cookie),
        serde_json::json!({ "csrf_token": "wrong", "tweets": [] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, err_body) = post_json(
        "/_admin/twitter/import-chunk",
        Some(&cookie),
        serde_json::json!({ "csrf_token": csrf, "tweets": [] }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(err_body.contains("対象ハンドル"));

    // 3. 2 アカウント分のハンドルを登録してバッチ取り込み
    let (st, _, _) = send_form_post(
        &app,
        "/_admin/twitter",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("enabled", "1"),
            ("handles", "acct_a, acct_b"),
            ("include_quotes", "1"),
            ("cutoff_hour", "7"),
            ("openkodo_model", "deepseek-v4.1-flash-1214"),
            ("extra_prompt", ""),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let chunk_payload = serde_json::json!({
        "csrf_token": csrf,
        "source_label": "archive",
        "tweets": [
            {
                "id": "1001",
                "handle": "acct_a",
                "text": "範囲外の投稿",
                "created_at": "2026-11-30T08:00:00+09:00",
                "url": "https://x.com/acct_a/status/1001",
                "media_urls": []
            },
            {
                "id": "1002",
                "handle": "acct_a",
                "text": "12月1日の投稿",
                "created_at": "2026-12-01T10:00:00+09:00",
                "url": "https://x.com/acct_a/status/1002",
                "is_quote": true,
                "quoted_author": "someone",
                "quoted_url": "https://x.com/someone/status/9999",
                "media_urls": ["https://pbs.twimg.com/media/abc.jpg"]
            },
            {
                "id": "1003",
                "handle": "acct_b",
                "text": "12月2日早朝は12月1日枠(JST 07:00区切り)",
                "created_at": "2026-12-02T05:30:00+09:00",
                "url": "https://x.com/acct_b/status/1003",
                "media_urls": []
            },
            {
                "id": "1004",
                "handle": "acct_b",
                "text": "12月2日の投稿",
                "created_at": "2026-12-02T09:00:00+09:00",
                "url": "https://x.com/acct_b/status/1004",
                "media_urls": []
            },
            {
                "id": "1005",
                "handle": "other_user",
                "text": "対象外ハンドル",
                "created_at": "2026-12-02T10:00:00+09:00",
                "media_urls": []
            },
            {
                "id": "1006",
                "handle": "acct_a",
                "text": "リプライは除外",
                "created_at": "2026-12-02T10:05:00+09:00",
                "is_reply": true,
                "media_urls": []
            }
        ]
    });

    let (st, _, resp_body) = post_json("/_admin/twitter/import-chunk", Some(&cookie), chunk_payload.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let resp: serde_json::Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(resp["accepted"], 4);
    assert_eq!(resp["duplicates"], 0);
    assert_eq!(resp["rejected"], 2);
    assert_eq!(
        resp["affected_days"],
        serde_json::json!(["2026-11-30", "2026-12-01", "2026-12-02"])
    );

    // 同じバッチを再送すると重複扱い
    let (st, _, resp_body2) = post_json("/_admin/twitter/import-chunk", Some(&cookie), chunk_payload).await;
    assert_eq!(st, StatusCode::OK);
    let resp2: serde_json::Value = serde_json::from_str(&resp_body2).unwrap();
    assert_eq!(resp2["accepted"], 0);
    assert_eq!(resp2["duplicates"], 4);
    assert_eq!(resp2["rejected"], 2);

    assert_eq!(
        state.twitter_inbox.snapshot().tweets[0].source_browser.as_deref(),
        Some("archive")
    );

    // 4. 不正な期間（開始日 > 終了日）は 400
    let (st, _, _) = post_json(
        "/_admin/twitter/generate-batch",
        Some(&cookie),
        serde_json::json!({
            "csrf_token": csrf,
            "start_day": "2026-12-05",
            "end_day": "2026-12-01"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. 期間指定バッチ生成（2026-12-01 〜 2026-12-02 のみ実行され、11-30 は生成されない）
    let (st, _, gen_body) = post_json(
        "/_admin/twitter/generate-batch",
        Some(&cookie),
        serde_json::json!({
            "csrf_token": csrf,
            "start_day": "2026-12-01",
            "end_day": "2026-12-02",
            "skip_up_to_date": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let gen_resp: serde_json::Value = serde_json::from_str(&gen_body).unwrap();
    assert_eq!(gen_resp["queued"], 2);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if content_dir.join("twitter/2026-12-01.md").exists()
            && content_dir.join("twitter/2026-12-02.md").exists()
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for batch diaries");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!content_dir.join("twitter/2026-11-30.md").exists());

    // 6. 完了後に同じ期間を `skip_up_to_date: true` で再投入すると両方スキップ
    let (st, _, gen_body2) = post_json(
        "/_admin/twitter/generate-batch",
        Some(&cookie),
        serde_json::json!({
            "csrf_token": csrf,
            "start_day": "2026-12-01",
            "end_day": "2026-12-02",
            "skip_up_to_date": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let gen2: serde_json::Value = serde_json::from_str(&gen_body2).unwrap();
    assert_eq!(gen2["queued"], 0);
    assert_eq!(gen2["skipped_up_to_date"], 2);
}

#[tokio::test]
async fn twitter_archive_days_skip_scheduler_and_cancel_all_stops_queue() {
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            // キャンセル確認用に意図的に長く待つ
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            axum::Json(serde_json::json!({
                "choices": [{
                    "message": { "content": "タイトル: 完了\n\nキャンセルされなかった" }
                }]
            }))
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("cancel-token"),
        Some(&mock_base),
        Some("cancel-key"),
    );
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    let (st, _, _) = send_form_post(
        &app,
        "/_admin/twitter",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("enabled", "1"),
            ("handles", "acct_a"),
            ("cutoff_hour", "7"),
            ("openkodo_model", "deepseek-v4.1-flash-1214"),
            ("extra_prompt", ""),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // 1. アーカイブ由来のみの過去日 (2026-10-01) はスケジューラ対象外、拡張由来を含む日 (2026-10-02) は対象
    let import_req = Request::builder()
        .method("POST")
        .uri("/_admin/twitter/import-chunk")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(
            serde_json::json!({
                "csrf_token": csrf,
                "source_label": "archive",
                "tweets": [
                    {
                        "id": "2001",
                        "handle": "acct_a",
                        "text": "アーカイブのみ",
                        "created_at": "2026-10-01T10:00:00+09:00",
                        "media_urls": []
                    },
                    {
                        "id": "2002",
                        "handle": "acct_a",
                        "text": "アーカイブ混在",
                        "created_at": "2026-10-02T10:00:00+09:00",
                        "media_urls": []
                    }
                ]
            })
            .to_string(),
        ))
        .unwrap();
    let (st, _, _) = send_request(&app, import_req).await;
    assert_eq!(st, StatusCode::OK);

    let live_req = Request::builder()
        .method("POST")
        .uri("/_api/twitter/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer cancel-token")
        .body(Body::from(
            serde_json::json!({
                "browser": "edge",
                "tweets": [{
                    "id": "2003",
                    "handle": "acct_a",
                    "text": "通常の拡張収集",
                    "created_at": "2026-10-02T12:00:00+09:00",
                    "media_urls": []
                }]
            })
            .to_string(),
        ))
        .unwrap();
    let (st, _, _) = send_request(&app, live_req).await;
    assert_eq!(st, StatusCode::OK);

    let now_utc = chrono::DateTime::parse_from_rfc3339("2026-10-10T12:00:00+09:00")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let due = find_due_unsummarized_days(&state.twitter_inbox.snapshot(), 7, now_utc);
    assert_eq!(due, vec!["2026-10-02".to_string()]);

    let (st, admin_html) = send_get(&app, "/_admin/twitter", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(admin_html.contains("未要約（アーカイブ・手動生成待ち）"));
    assert!(admin_html.contains("未要約（自動実行待ち）"));

    // 2. 手動投入後に「キュー全停止」ボタンで即座にキャンセルされる（CSRF / 認証ガード付き）
    let batch_req = Request::builder()
        .method("POST")
        .uri("/_admin/twitter/generate-batch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(
            serde_json::json!({
                "csrf_token": csrf,
                "days": ["2026-10-01", "2026-10-02"]
            })
            .to_string(),
        ))
        .unwrap();
    let (st, _, _) = send_request(&app, batch_req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(state.twitter_jobs.snapshot_active().len(), 2);

    let (st, active_html) = send_get(&app, "/_admin/twitter", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(active_html.contains("/_admin/twitter/cancel-all"));
    assert!(active_html.contains("キュー全停止"));

    let (st, _, _) = send_form_post(
        &app,
        "/_admin/twitter/cancel-all",
        Some(&cookie),
        &[("csrf_token", "bad")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(state.twitter_jobs.snapshot_active().len(), 2);

    let (st, headers, _) = send_form_post(
        &app,
        "/_admin/twitter/cancel-all",
        Some(&cookie),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/_admin/twitter?cancelled=2");
    assert!(state.twitter_jobs.snapshot_active().is_empty());

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!content_dir.join("twitter/2026-10-01.md").exists());
    assert!(!content_dir.join("twitter/2026-10-02.md").exists());
}

#[tokio::test]
async fn dated_section_index_supports_numbered_pagination_and_preserves_filters() {
    let (app, _guard, content_dir) = setup_test_app(false);
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    for day in 1..=25u32 {
        let md = format!(
            "# 2026-11-{day:02}「テスト日記{day:02}」\n<!-- tags: twitter-diary, keep -->\n\n本文 {day:02}\n"
        );
        fs::write(content_dir.join(format!("twitter/2026-11-{day:02}.md")), md).unwrap();
    }

    // 1 ページ目: 最新 20 件 (25..=6) + 番号リンク `1` `2` `次へ`
    let (st, p1) = send_get(&app, "/twitter/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(p1.contains("テスト日記25"));
    assert!(p1.contains("テスト日記06"));
    assert!(!p1.contains("テスト日記05"));
    assert!(p1.contains("<strong class=\"page-current\">1</strong>"));
    assert!(p1.contains("<a href=\"/twitter/?page=2\">2</a>"));
    assert!(p1.contains("次へ &raquo;"));
    assert!(p1.contains("全 25 件 / 1〜20 件目"));
    assert!(p1.rfind("テスト日記06").unwrap() < p1.find("<h2>タグ一覧</h2>").unwrap());

    // 2 ページ目: 残り 5 件 (5..=1) + `前へ` `1` `2`
    let (st, p2) = send_get(&app, "/twitter/?page=2", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(p2.contains("テスト日記05"));
    assert!(p2.contains("テスト日記01"));
    assert!(!p2.contains("テスト日記06"));
    assert!(p2.contains("&laquo; 前へ"));
    assert!(p2.contains("<a href=\"/twitter/\">1</a>"));
    assert!(p2.contains("<strong class=\"page-current\">2</strong>"));
    assert!(p2.contains("全 25 件 / 21〜25 件目"));

    // 範囲外・不正値も安全に丸める
    let (st, p_over) = send_get(&app, "/twitter/?page=999", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(p_over.contains("<strong class=\"page-current\">2</strong>"));

    let (st, p_bad) = send_get(&app, "/twitter/?page=abc", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(p_bad.contains("<strong class=\"page-current\">1</strong>"));

    // 絞り込みパラメータがページリンクに維持される
    let (st, p_tag) = send_get(&app, "/twitter/?tag=keep&page=1", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(p_tag.contains("href=\"/twitter/?tag=keep&amp;page=2\""));
}

#[tokio::test]
async fn twitter_tags_search_isolation_ai_tags_backfill_and_memory_work() {
    // 1. パース・タグサニタイズ・既存日記判定の単体テスト
    let parsed = parse_generated_diary(
        "TITLE: 深夜の艦これとRust\n\
         TAGS: #艦これ, Rust, twitter-diary, 深夜作業, なし, 5個目切り捨て\n\
         MEMORY_UPDATE:\n\
         - 艦これと Rust をよく触る\n\
         - 夜更かししがち\n\n\
         今日はお兄ちゃんがずっと艦これと Rust をやってたんだよ！",
        &[],
    )
    .unwrap();
    assert_eq!(parsed.title, "深夜の艦これとRust");
    assert_eq!(parsed.tags, vec!["艦これ", "Rust", "深夜作業", "5個目切り捨て"]);
    assert_eq!(
        parsed.memory_update.as_deref(),
        Some("- 艦これと Rust をよく触る\n- 夜更かししがち")
    );
    assert!(parsed.body.contains("艦これと Rust"));
    assert_eq!(sanitize_ai_tags("なし, twitter-diary, #料理, 料理, 大学"), vec!["料理", "大学"]);

    let untagged_md = "# 2026-12-01「無題の日」\n<!-- tags: twitter-diary, alice -->\n\n## ゆいの日記\n\nお兄ちゃんがラーメン食べてた。\n\n## ツイートログ\n\n- **12:00** `@alice` ([元ツイート](https://x.com/alice/status/1))\n  ラーメン\n";
    let tagged_md = merge_tags_into_diary_markdown(
        untagged_md,
        &["alice".to_string()],
        &["ラーメン".to_string(), "食事".to_string()],
    );
    assert!(diary_needs_ai_tags(untagged_md, &["alice".to_string()]));
    assert!(!diary_needs_ai_tags(&tagged_md, &["alice".to_string()]));
    assert!(tagged_md.contains("<!-- tags: twitter-diary, ラーメン, 食事 -->"));
    assert!(!tagged_md.contains("<!-- tags: twitter-diary, alice"));
    assert!(tagged_md.contains("お兄ちゃんがラーメン食べてた。"));

    // 2. ウィジェット分離 (`{{tags}}` / `{{search}}` vs `{{twitter_tags}}` / `{{twitter_search}}`)
    let pages = vec![
        PageSummary {
            slug: "diary/2026-12-01".to_string(),
            url: "/diary/2026-12-01.html".to_string(),
            title: "通常日記".to_string(),
            tags: vec!["通常タグ".to_string()],
            diary_date: Some("2026-12-01".to_string()),
            twitter_date: None,
            body_text: "# 通常日記\n通常本文".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
        PageSummary {
            slug: "twitter/2026-12-01".to_string(),
            url: "/twitter/2026-12-01.html".to_string(),
            title: "Twitter日記".to_string(),
            tags: vec!["twitter-diary".to_string(), "TW専用タグ".to_string()],
            diary_date: None,
            twitter_date: Some("2026-12-01".to_string()),
            body_text: "# Twitter日記\nTW本文".to_string(),
            modified: SystemTime::UNIX_EPOCH,
        },
    ];
    let widgets_html = render_markdown_with_widgets(
        "{{tags}}\n{{twitter_tags}}\n{{twitter_search}}",
        &WidgetContext {
            pages: &pages,
            calendar_ym: Some((2026, 12)),
        },
    );
    assert!(widgets_html.contains("href=\"/search?tag=%E9%80%9A%E5%B8%B8%E3%82%BF%E3%82%B0\""));
    assert!(widgets_html.contains("href=\"/search?scope=twitter&tag=TW%E5%B0%82%E7%94%A8%E3%82%BF%E3%82%B0\""));
    assert!(widgets_html.contains("name=\"scope\" value=\"twitter\""));

    // 3. HTTP + モック OpenKodo: タグ補完・初期メモリ生成・生成時メモリ参照＆自動追記
    let seen_users = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_users_clone = Arc::clone(&seen_users);
    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let users = Arc::clone(&seen_users_clone);
            async move {
                let sys = payload["messages"][0]["content"].as_str().unwrap_or("").to_string();
                let usr = payload["messages"][1]["content"].as_str().unwrap_or("").to_string();
                users.lock().unwrap().push(usr);
                let reply = if sys.contains("タグ付け担当") {
                    "TAGS: ラーメン, 昼食, 散歩"
                } else if sys.contains("記憶ノート整理係") {
                    "- ラーメンが好き\n- よく Rust を書く"
                } else {
                    "TITLE: メモリ活用の日\nTAGS: 開発, 夜景\nMEMORY_UPDATE:\n- 夜景の写真も好き\n\n今日は開発しながら夜景を見てたみたいだよ！"
                };
                axum::Json(serde_json::json!({
                    "choices": [{ "message": { "content": reply } }]
                }))
            }
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, guard, content_dir), state) = setup_test_app_with_twitter(
        true,
        Some("mem-token"),
        Some(&mock_base),
        Some("mem-key"),
    );
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    let _ = send_form_post(
        &app,
        "/_admin/twitter",
        Some(&cookie),
        &[
            ("csrf_token", &csrf),
            ("enabled", "1"),
            ("handles", "alice"),
            ("cutoff_hour", "7"),
            ("openkodo_model", "deepseek-v4.1-flash-1214"),
            ("memory_auto_update", "1"),
            ("extra_prompt", ""),
        ],
    )
    .await;

    fs::create_dir_all(content_dir.join("diary")).unwrap();
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::write(
        content_dir.join("diary/2026-11-30.md"),
        "# 通常メモ\n<!-- tags: rust -->\n\nRust の勉強をした。\n",
    )
    .unwrap();
    fs::write(content_dir.join("twitter/2026-12-01.md"), untagged_md).unwrap();
    fs::write(content_dir.join("twitter/2026-12-02.md"), tagged_md.replace("2026-12-01", "2026-12-02")).unwrap();

    // 検索ページでも通常 vs Twitter が完全分離（左ペイン {{recent}} のリンクは除く）
    let (st, reg_s) = send_get(&app, "/search?tag=rust", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(reg_s.contains("value=\"rust\""));
    assert!(!reg_s.contains("value=\"twitter-diary\""));
    assert!(reg_s.contains("検索結果: <strong>1</strong> 件"));
    let (st, tw_s) = send_get(&app, "/search?scope=twitter&tag=twitter-diary", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(tw_s.contains("value=\"twitter-diary\""));
    assert!(!tw_s.contains("value=\"rust\""));
    assert!(tw_s.contains("検索結果: <strong>2</strong> 件"));
    assert!(!tw_s.contains("<h2><a href=\"/diary/2026-11-30.html\">"));

    // 過去日記タグ補完: タグなし 1 件 (2026-12-01) のみ更新される
    let (st, hdrs, _) = send_form_post(
        &app,
        "/_admin/twitter/backfill-tags",
        Some(&cookie),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/_admin/twitter?tags_queued=1");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let md_now = fs::read_to_string(content_dir.join("twitter/2026-12-01.md")).unwrap();
        if md_now.contains("ラーメン, 昼食, 散歩") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for tag backfill");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // 初期メモリ生成 → data/twitter_memory.json に非公開保存される
    let (st, hdrs, _) = send_form_post(
        &app,
        "/_admin/twitter/memory/init",
        Some(&cookie),
        &[("csrf_token", &csrf)],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/_admin/twitter?memory_queued=1");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if state.twitter_memory.get().content.contains("ラーメンが好き") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for memory init");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(guard.path().join("data/twitter_memory.json").exists());
    let (st, _) = send_get(&app, "/data/twitter_memory.json", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 次の日記生成で共有メモリが参照され、AI タグ＆メモリ自動追記が反映される
    let live_req = Request::builder()
        .method("POST")
        .uri("/_api/twitter/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer mem-token")
        .body(Body::from(
            serde_json::json!({
                "browser": "edge",
                "tweets": [{
                    "id": "3001",
                    "handle": "alice",
                    "text": "開発しながら夜景見た",
                    "created_at": "2026-12-03T22:00:00+09:00",
                    "media_urls": []
                }]
            })
            .to_string(),
        ))
        .unwrap();
    let (st, _, _) = send_request(&app, live_req).await;
    assert_eq!(st, StatusCode::OK);
    let _ = send_form_post(
        &app,
        "/_admin/twitter/generate",
        Some(&cookie),
        &[("csrf_token", &csrf), ("day", "2026-12-03")],
    )
    .await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if content_dir.join("twitter/2026-12-03.md").exists() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for diary with memory");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let dec3_md = fs::read_to_string(content_dir.join("twitter/2026-12-03.md")).unwrap();
    assert!(dec3_md.contains("<!-- tags: twitter-diary, 開発, 夜景 -->"));
    assert!(!dec3_md.contains("<!-- tags: twitter-diary, alice"));
    assert!(state.twitter_memory.get().content.contains("夜景の写真も好き"));
    assert!(
        seen_users
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains("ゆいが覚えているお兄ちゃんについてのメモ") && u.contains("ラーメンが好き"))
    );
    assert!(
        seen_users
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains("参考: 既存タグ一覧") && u.contains("ラーメン") && !u.contains("ラーメン(1)"))
    );
    assert!(
        seen_users
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains("参考：既存の Twitter 日記タグ") && u.contains("ラーメン") && !u.contains("ラーメン(2)"))
    );
}

#[tokio::test]
async fn twitter_force_retag_uses_unbiased_two_pass_and_synonym_merge() {
    let seen_pass1_users = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let pass2_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_p1 = Arc::clone(&seen_pass1_users);
    let p2_flag = Arc::clone(&pass2_called);

    let mock_router = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let seen_p1 = Arc::clone(&seen_p1);
            let p2_flag = Arc::clone(&p2_flag);
            async move {
                let sys = payload["messages"][0]["content"].as_str().unwrap_or("").to_string();
                let usr = payload["messages"][1]["content"].as_str().unwrap_or("").to_string();
                let reply = if sys.contains("タグ名寄せ") {
                    p2_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    serde_json::json!({ "map": { "大学": "大学生活", "家族": "" } }).to_string()
                } else {
                    seen_p1.lock().unwrap().push(usr.clone());
                    if usr.contains("コミケ") {
                        "TAGS: コミケ, 大学, 兄弟".to_string()
                    } else {
                        "TAGS: 艦これ, 大学生活, 家族".to_string()
                    }
                };
                axum::Json(serde_json::json!({
                    "choices": [{ "message": { "content": reply } }]
                }))
            }
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let ((app, _guard, content_dir), _state) = setup_test_app_with_twitter(
        true,
        Some("p2-token"),
        Some(&mock_base),
        Some("p2-key"),
    );
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&app).await;
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-01.md"),
        "# 2026-12-01「コミケの日」\n<!-- tags: twitter-diary, 家族 -->\n\n## ゆいの日記\n\nコミケのチケット買ったよ！\n",
    )
    .unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-02.md"),
        "# 2026-12-02「艦これの日」\n<!-- tags: twitter-diary, 家族 -->\n\n## ゆいの日記\n\n艦これのイベント頑張ってた！\n",
    )
    .unwrap();

    let (st, hdrs, _) = send_form_post(
        &app,
        "/_admin/twitter/backfill-tags",
        Some(&cookie),
        &[("csrf_token", &csrf), ("force", "1")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/_admin/twitter?tags_queued=2");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if pass2_called.load(std::sync::atomic::Ordering::SeqCst)
            && fs::read_to_string(content_dir.join("twitter/2026-12-01.md"))
                .unwrap()
                .contains("コミケ, 大学生活")
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for 2-pass retag");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Pass 1 では既存タグ一覧が一切渡されていないこと（初期バイアスなし）
    for usr in seen_pass1_users.lock().unwrap().iter() {
        assert!(!usr.contains("既存タグ一覧"));
    }
    let md1 = fs::read_to_string(content_dir.join("twitter/2026-12-01.md")).unwrap();
    let md2 = fs::read_to_string(content_dir.join("twitter/2026-12-02.md")).unwrap();
    assert!(md1.contains("<!-- tags: twitter-diary, コミケ, 大学生活 -->"));
    assert!(!md1.contains("兄弟"));
    assert!(md2.contains("<!-- tags: twitter-diary, 艦これ, 大学生活 -->"));
    assert!(!md2.contains("家族"));

    // 2 件以上のタグは直接表示し、1 件だけのタグは <details> に折りたたむ
    let (st, tw_idx) = send_get(&app, "/twitter/", None).await;
    assert_eq!(st, StatusCode::OK);
    let details_pos = tw_idx.find("class=\"single-tags-details\"").unwrap();
    let uni_pos = tw_idx.find("大学生活 (2)").unwrap();
    let comiket_pos = tw_idx.find("コミケ (1)").unwrap();
    assert!(uni_pos < details_pos);
    assert!(comiket_pos > details_pos);
}

#[tokio::test]
async fn rss_feed_combines_diary_and_twitter_diary_sorted_by_date() {
    let (app, _guard, content_dir) = setup_test_app(false);
    fs::create_dir_all(content_dir.join("diary")).unwrap();
    fs::create_dir_all(content_dir.join("twitter")).unwrap();
    fs::write(
        content_dir.join("diary/2026-12-20.md"),
        "# 通常日記テスト & <XML>\n<!-- tags: rust -->\n\n今日は Rust を書いたよ。\n",
    )
    .unwrap();
    fs::write(
        content_dir.join("twitter/2026-12-21.md"),
        "# 2026-12-21「Twitter日記テスト」\n<!-- tags: twitter-diary, 艦これ -->\n\n## ゆいの日記\n\n今日はお兄ちゃんが艦これをやってた！\n\n## ツイートログ\n\n- **10:00** `@acct` ログ本文は入れない\n",
    )
    .unwrap();
    fs::write(
        content_dir.join("about.md"),
        "# このサイトについて\n\n通常ページは RSS に入らない。\n",
    )
    .unwrap();

    let (st, index_html) = send_get(&app, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(index_html.contains("type=\"application/rss+xml\""));
    assert!(index_html.contains("href=\"/rss.xml\""));

    let req = Request::builder()
        .method("GET")
        .uri("/rss.xml")
        .header(header::HOST, "example.test")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, xml) = send_request(&app, req).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/rss+xml")
    );
    assert!(xml.contains("<rss version=\"2.0\""));
    assert!(xml.contains("<title>通常日記テスト &amp; &lt;XML&gt;</title>"));
    assert!(xml.contains("<link>http://example.test/twitter/2026-12-21.html</link>"));
    assert!(xml.contains("<category>Twitter日記</category>"));
    assert!(xml.contains("<category>艦これ</category>"));
    assert!(xml.contains("<category>日記</category>"));
    assert!(xml.contains("<category>rust</category>"));
    assert!(xml.contains("今日はお兄ちゃんが艦これをやってた！"));
    assert!(!xml.contains("ログ本文は入れない"));
    assert!(!xml.contains("このサイトについて"));
    // 新しい日付 (2026-12-21) が先に来る
    assert!(xml.find("2026-12-21").unwrap() < xml.find("2026-12-20").unwrap());

    // `/feed.xml` エイリアスも同じ RSS を返す
    let (st_alias, _) = send_get(&app, "/feed.xml", None).await;
    assert_eq!(st_alias, StatusCode::OK);
}
