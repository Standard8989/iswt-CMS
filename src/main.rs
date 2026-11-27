//! `iswt-CMS` Web サーバー本体（Phase 1: 静的 Markdown 配信・3ペインレイアウト）。
//!
//! ## 使っている主な外部クレート（ライブラリ）
//! - `tokio`: 非同期 I/O ランタイム（C# の Task ランタイムをマクロで用意するイメージ）
//! - `axum`: HTTP ルーティング、リクエスト抽出（Extractor）、レスポンス生成
//! - `tower-http`: `ServeDir` による静的ファイル（CSS など）配信
//! - `pulldown-cmark`: Markdown 文字列 → HTML 文字列への変換
//! - `minijinja`: `templates/layout.html` へのデータ差し込み
//!
//! ## C/C++ / C# 経験者向けの Rust 構文早見メモ
//! - `String` と `&str`: `String` は所有権ありの可変文字列（`std::string`）、`&str` は借用ビュー（`std::string_view` / `ReadOnlySpan<char>`）。
//!   `PathBuf` と `&Path` も同じ関係（`std::filesystem::path` とその参照）。
//! - `Option<T>` と `Result<T, E>`: Rust には `null` も例外 `try/catch` も無い。
//!   代わりに「有(`Some`) / 無(`None`)」「成功(`Ok`) / 失敗(`Err`)」を戻り値の型で受け渡しする。
//! - 変数は基本イミュータブル（`const` 相当）。書き換える変数だけ `let mut` を付ける。型は `変数: 型` と後ろに書く。
//! - `&変数` は所有権を移動（move）させず「読み取り専用で貸す（借用）」記号（`const T&` 相当）。
//! - ブロック `{ ... }` の最後の行にセミコロン `;` を書かないと、それがそのまま戻り値（`return ...;`）になる。
//! - `名前!(...)` の `!` はマクロ（コンパイル時に展開）。`#[...]` は C# の `[Attribute]` 相当。

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    // `Arc` (Atomic Reference Counted) はスレッド安全な共有スマートポインタ（C++ の `std::shared_ptr` 相当）。
    // Axum の各リクエスト処理は複数スレッドに跨って並列実行されうるため、共有状態は `Arc` で包む。
    sync::Arc,
    time::SystemTime,
};

use axum::{
    Router,
    // `std::path::Path` と名前が衝突するため、`axum::extract::Path` は `AxumPath` に改名（`as`）して import。
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use minijinja::{Environment, Value, context};
use pulldown_cmark::{Options, Parser, html};
use tower_http::services::ServeDir;

/// アプリケーション全体で共有する読み取り専用の設定・状態。
/// - 構造体の中に長期保存する文字列は所有権を持つ `String` / `PathBuf` にする。
/// - `#[derive(Clone)]`: 複製（`.clone()`）機能を自動生成する属性。
///   `Arc<AppState>` で包んで使う場合、リクエストごとの `.clone()` は参照カウントを +1 するだけで、
///   中の `String` 等はコピーされない。
#[derive(Clone)]
struct AppState {
    site_title: String,
    site_comment: String,
    author: String,
    content_dir: PathBuf,
    template_path: PathBuf,
    styles_dir: PathBuf,
}

/// 左ペイン「最近の更新」や右ペイン「ページ一覧」で使うページ要約情報。
/// `Debug` を derive しておくと `println!("{:?}", summary)` で中身をデバッグ表示できる。
#[derive(Clone, Debug)]
struct PageSummary {
    url: String,
    title: String,
    modified: SystemTime,
}

/// `#[tokio::main]` マクロにより、この `async fn main()` を駆動するための
/// Tokio マルチスレッド非同期ランタイムの初期化コードがコンパイル時に自動展開される。
#[tokio::main]
async fn main() {
    // 環境変数 `PORT` を読み、未設定や数値変換失敗時は既定値 3000 を使う。
    // `u16` は符号なし 16bit 整数（`ushort` / `uint16_t`）。
    // 1. `env::var("PORT")` -> `Result<String, _>`（環境変数があるか）
    // 2. `.ok()` -> `Option<String>`（エラー詳細を捨てて Some/None に変換）
    // 3. `.and_then(|v| v.parse().ok())` -> 中身 `v` があれば `u16` へパース（左辺 `: u16` から型推論される）
    // 4. `.unwrap_or(3000)` -> `None` なら 3000 を採用
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);

    // 文字列リテラル `"..."` は読み取り専用スライス（`&str`）なので、`.to_string()` や `PathBuf::from()` で
    // 所有権のある `String` / `PathBuf` に変換してから構造体に詰める。それを `Arc::new(...)` で共有ポインタ化する。
    let state = Arc::new(AppState {
        site_title: "Standard".to_string(),
        site_comment: "Standard's homepage".to_string(),
        author: "standard".to_string(),
        content_dir: PathBuf::from("content"),
        template_path: PathBuf::from("templates/layout.html"),
        styles_dir: PathBuf::from("static/styles"),
    });

    // ルーティング組み立てを `build_app()` に切り出しておくことで、
    // 本番起動だけでなくテストコードからも同じ `Router` を直接テストできる。
    let app = build_app(state);

    // `::` は静的関数（関連関数）の呼び出し。IPv4 (127.0.0.1) とポート番号の組からアドレスを作る。
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    // `!` 付きはマクロ。`{addr}` は C# の `$"... {addr}"` と同じく変数の埋め込み。
    println!("iswt-CMS listening on http://{addr}/");

    // Tokio の非同期 TCP リスナーでポートを開き、Axum サーバーを起動して待ち受ける。
    // Rust の `.await` は C# の `await ...` と同じ意味で後ろに繋ぐ。`.expect()` は失敗時に即終了する指定。
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("server error");
}

/// 共有状態 `AppState` を受け取って Axum の `Router`（URL 振り分け表）を組み立てる。
///
/// テスト時は本番の TCP ポートを開かず、この `Router` に直接リクエストを流し込むことで
/// 実際の Web リクエストと全く同じルーティング・HTML 描画・404 判定を自動検証できる。
fn build_app(state: Arc<AppState>) -> Router {
    // Axum のルーティング定義（C# の Fluent API みたいなメソッドチェーン）。
    // 固定パス（`/` や `/pagelist`）がワイルドカード `/{*path}` より優先してマッチする。
    Router::new()
        // `get(ハンドラ関数)` で GET リクエストを紐付ける。
        .route("/", get(show_index))
        .route("/pagelist", get(show_pagelist))
        .route("/pagelist.html", get(show_pagelist))
        // Axum 0.8 以降のワイルドカード構文 `{*path}`（0.7 以前は `/*path` だった）。
        // `/` に続く任意の階層（例: `dev/note.html`）を丸ごとキャプチャする。
        .route("/{*path}", get(show_page))
        // `nest_service`: `/styles/...` 以下の配信を `tower_http` の `ServeDir` に丸ごと委譲する。
        // `ServeDir` はディレクトリトラバーサル防止や Content-Type 判定を自動で行う。
        .nest_service("/styles", ServeDir::new(&state.styles_dir))
        // すべてのハンドラから `State<Arc<AppState>>` として参照できるよう状態を紐付ける。
        .with_state(state)
}

/// トップページ (`GET /`) 用ハンドラ。
///
/// - 引数 `State(state): State<Arc<AppState>>` は「パターン分解」:
///   Axum の Extractor が用意した `State(...)` の皮を剥いて、中の `Arc<AppState>` を `state` に受け取る。
/// - 戻り値 `-> Response`: HTTP ステータス・ヘッダ・ボディをまとめた統一レスポンス型。
async fn show_index(State(state): State<Arc<AppState>>) -> Response {
    // `&state` で `Arc<AppState>` を貸すと、関数側の引数 `&AppState` に自動変換（Deref）される。
    // 行末に `;` が無いので、この式の評価結果がそのまま関数の戻り値（`return ...;`）になる。
    render_markdown_page(&state, "index", false).await
}

/// 個別ページ (`GET /{*path}`) 用ハンドラ。
///
/// 引数を並べるだけで複数の Extractor を使える:
/// - `State(...)`: 共有状態を取り出す
/// - `AxumPath(raw_path)`: URL の `{*path}` にマッチした文字列を取り出す（タプル構造体の分解）
async fn show_page(
    State(state): State<Arc<AppState>>,
    AxumPath(raw_path): AxumPath<String>,
) -> Response {
    // `let Some(変数) = 式 else { 早期リターン };` は、`None` だったとき即帰るガード節。
    // `Some` なら `slug` がそのまま下の行で使える（C# の out 変数＋早期 return に近い）。
    let Some(slug) = normalize_slug(&raw_path) else {
        return render_not_found(&state, &raw_path).await;
    };
    render_markdown_page(&state, &slug, true).await
}

/// ページ一覧 (`GET /pagelist`, `GET /pagelist.html`) 用ハンドラ。
async fn show_pagelist(State(state): State<Arc<AppState>>) -> Response {
    let pages = collect_pages(&state.content_dir);
    // 後から `.push_str()` で追記するため `mut`（可変）にする。
    let mut body = String::from("<h1>ページ一覧</h1>\n<ul>\n");
    // `&pages` を回すことで `pages` 本体の所有権を奪わずに各要素を読み取り参照で借りる。
    for page in &pages {
        // タイトルや URL に `<` や `"` 等が含まれていても崩れないよう HTML エスケープする。
        body.push_str(&format!(
            "  <li><a href=\"{}\">{}</a></li>\n",
            escape_html(&page.url),
            escape_html(&page.title)
        ));
    }
    body.push_str("</ul>\n");

    render_layout(&state, "ページ一覧", &body, true, StatusCode::OK)
}

/// 指定スラッグに対応する Markdown ファイルを探して読み込み、HTML 化してレスポンスを返す。
async fn render_markdown_page(
    state: &AppState,
    slug: &str,
    show_breadcrumbs: bool,
) -> Response {
    let Some(md_path) = resolve_content_file(&state.content_dir, slug) else {
        return render_not_found(state, slug).await;
    };

    // `Result` 版の `let Ok(変数) = 式 else { ... };`。読み込みエラー（`Err`）なら HTTP 500 で抜ける。
    let Ok(markdown) = fs::read_to_string(&md_path) else {
        // `(StatusCode, &str)` のタプルは `IntoResponse` トレイトを実装しており、
        // `.into_response()` を呼ぶだけでちゃんとした HTTP 500 レスポンスに変換される。
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to read page").into_response();
    };

    // `# タイトル` が見つからなければ（`None` なら）、`|| ...`（引数なしクロージャ）を実行して `slug` をタイトルにする。
    let page_title = extract_title(&markdown).unwrap_or_else(|| slug.to_string());
    let content_html = render_markdown(&markdown);
    render_layout(state, &page_title, &content_html, show_breadcrumbs, StatusCode::OK)
}

/// 404 Not Found ページを 3 ペインレイアウト付きで生成する。
async fn render_not_found(state: &AppState, label: &str) -> Response {
    let body = format!(
        "<div class='entry'>\n<h2>404 Not Found</h2>\n<p>ページ <code>{}</code> が見つかりませんでした。</p>\n</div>\n",
        escape_html(label)
    );
    render_layout(state, "Not Found", &body, true, StatusCode::NOT_FOUND)
}

/// `minijinja` を使って共通テンプレート (`templates/layout.html`) をレンダリングし、HTTP レスポンスにする。
fn render_layout(
    state: &AppState,
    page_title: &str,
    content_html: &str,
    show_breadcrumbs: bool,
    status: StatusCode,
) -> Response {
    // 開発中に `layout.html` を編集したら即反映されるよう、今はリクエスト毎に読み込んでいる。
    let Ok(template_src) = fs::read_to_string(&state.template_path) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Missing layout.html").into_response();
    };

    // 左ペイン用の `content/menu.md` を HTML 化（`.map()` は成功時だけ変換、`.unwrap_or_default()` で失敗時は空文字列 `""`）。
    let menu_html = fs::read_to_string(state.content_dir.join("menu.md"))
        .map(|s| render_markdown(&s))
        .unwrap_or_default();

    // `minijinja` へ渡すデータ（`Value`）を組み立てる。
    // - `|p: &PageSummary| ...` はクロージャ（C# の `p => ...`）。
    // - `context!(キー => 値)` マクロで、構造体にシリアライズ用属性を付けずにテンプレート用の辞書を作れる。
    // - `.iter().take(10).map(...).collect()` は C# の LINQ `.Take(10).Select(...).ToList()` 相当。
    //   `Vec<Value>`（C++ の `std::vector` / C# の `List<Value>`）へ集約している。
    let all_pages = collect_pages(&state.content_dir);
    let to_ctx = |p: &PageSummary| context!(url => p.url.as_str(), title => p.title.as_str());
    let recent_ctx: Vec<Value> = all_pages.iter().take(10).map(to_ctx).collect();
    let all_ctx: Vec<Value> = all_pages.iter().map(to_ctx).collect();

    // `Environment` は MiniJinja のテンプレート管理本体（設定・テンプレート群を保持する）。
    let mut env = Environment::new();
    if env.add_template("layout.html", &template_src).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Invalid template syntax").into_response();
    }
    let Ok(tmpl) = env.get_template("layout.html") else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Template lookup failed").into_response();
    };

    // テンプレート内の `{{ ... }}` や `{% ... %}` に変数を流し込んで HTML 文字列を生成。
    let rendered = tmpl.render(context!(
        site_title => state.site_title.as_str(),
        site_comment => state.site_comment.as_str(),
        author => state.author.as_str(),
        page_title => page_title,
        show_breadcrumbs => show_breadcrumbs,
        menu_html => menu_html,
        content_html => content_html,
        recent_pages => recent_ctx,
        all_pages => all_ctx,
    ));

    // `match` は Rust のパターンマッチ分岐（C# の `switch` 式に近く、全ケース網羅が必須）。
    // どちらの分岐も `;` 無しなので、そのままこの関数の戻り値になる。
    match rendered {
        // `(StatusCode, Html<String>).into_response()` により、指定ステータスコードかつ
        // `Content-Type: text/html; charset=utf-8` 付きのレスポンスへ自動変換される。
        Ok(html) => (status, Html(html)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template render error: {err}"),
        )
            .into_response(),
    }
}

/// リクエストパスを安全なコンテンツスラッグへ正規化し、パストラバーサル等を遮断する。
///
/// 戻り値 `Option<String>`: 正常なら `Some("...")`、危険・不正なパスなら `None`。
/// 例: `"about.html"` -> `Some("about")`, `"dev/"` -> `Some("dev/index")`, `"../etc"` -> `None`
fn normalize_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some("index".to_string());
    }

    let had_trailing_slash = trimmed.ends_with('/');
    let without_suffix = trimmed
        .trim_end_matches('/')
        .strip_suffix(".html")
        .unwrap_or_else(|| trimmed.trim_end_matches('/'));

    // `Vec::new()` で空の可変配列（`std::vector` 相当）を作る。型は下の `parts.push(seg)` から `Vec<&str>` と推論される。
    let mut parts = Vec::new();
    for seg in without_suffix.split('/') {
        // 空セグメント（`a//b`）、相対参照（`.` / `..`）、ドット始まり隠しファイル（`.env` 等）を拒否。
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return None;
        }
        // Windows 区切り文字、NUL バイト、ドライブレターやスキーム風コロンを拒否。
        if seg.contains('\\') || seg.contains('\0') || seg.contains(':') {
            return None;
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        return Some("index".to_string());
    }
    if had_trailing_slash {
        parts.push("index");
    }
    Some(parts.join("/"))
}

/// スラッグに対応する `.md` ファイルの実パスを解決する（`{slug}.md` 優先、無ければ `{slug}/index.md`）。
fn resolve_content_file(content_dir: &Path, slug: &str) -> Option<PathBuf> {
    let direct = content_dir.join(format!("{slug}.md"));
    if direct.is_file() {
        return Some(direct);
    }
    let dir_index = content_dir.join(slug).join("index.md");
    if dir_index.is_file() {
        return Some(dir_index);
    }
    None
}

/// `content_dir` 配下の全ページを収集し、更新日時の新しい順（同時刻なら URL 昇順）で返す。
fn collect_pages(content_dir: &Path) -> Vec<PageSummary> {
    let mut out = Vec::new();
    collect_pages_recursive(content_dir, content_dir, &mut out);
    // `b` と `a` を逆にして `cmp` することで降順（新しい順）になる。
    // `.then_with(...)` は比較結果が同じ（`Equal`）だった時の第 2 ソートキー指定。
    out.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.url.cmp(&b.url)));
    out
}

/// `collect_pages` の再帰探索本体（`menu.md` と `pagelist.md` は一覧対象から除外）。
fn collect_pages_recursive(root: &Path, dir: &Path, out: &mut Vec<PageSummary>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    // `entries` の各要素は `Result<DirEntry, Error>`。`.flatten()` でエラー項目を飛ばして成功分だけループする。
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_pages_recursive(root, &path, out);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        // ルート直下の `menu.md`（左メニュー用）と `pagelist.md`（専用ルート扱い）は一覧から除外。
        if path.parent() == Some(root) && (name_str == "menu.md" || name_str == "pagelist.md") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_no_ext = rel.with_extension("");
        let slug = rel_no_ext.to_string_lossy().replace('\\', "/");
        // `if ... { 値 } else if let Some(x) = ... { 値 } else { 値 }` は Rust ではそのまま式として値を返せる。
        // `if let Some(prefix) = ...` は「`Some` に一致した時だけ `prefix` を使ってこの分岐を実行」する構文。
        let url = if slug == "index" {
            "/".to_string()
        } else if let Some(prefix) = slug.strip_suffix("/index") {
            format!("/{prefix}/")
        } else {
            format!("/{slug}.html")
        };

        let title = fs::read_to_string(&path)
            .ok()
            .and_then(|s| extract_title(&s))
            .unwrap_or_else(|| slug.clone());
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        out.push(PageSummary {
            url,
            title,
            modified,
        });
    }
}

/// Markdown 先頭の最初の非空行が `# タイトル` であれば、その文字列をページタイトルとして抽出する。
fn extract_title(markdown: &str) -> Option<String> {
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# ") {
            return Some(rest.trim().to_string());
        }
        break;
    }
    None
}

/// `pulldown-cmark` で Markdown 文字列を HTML 文字列に変換する。
///
/// Note: `pulldown-cmark` は Markdown 中の生 HTML タグをそのまま出力する仕様のため、
/// 信頼できない投稿（将来の BBS 等）を扱う際は `ammonia` クレート等でのサニタイズが必要になる。
fn render_markdown(markdown: &str) -> String {
    let mut opts = Options::empty();
    // GitHub Flavored Markdown 相当の拡張（表・打ち消し線・チェックボックス付きリスト）を有効化。
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    // `Parser` はイテレータとして構文イベントを順に生成し、`html::push_html` がそれを HTML 文字列へ書き出す。
    let parser = Parser::new_ext(markdown, opts);
    let mut out = String::new();
    html::push_html(&mut out, parser);
    out
}

/// HTML 属性値・テキスト向けに特殊文字 5 種をエスケープする（XSS 防止用）。
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        // `match` の `_` は C/C++/C# の `default:` に相当（文字は全通り書けないので残り全部を拾う）。
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// `#[cfg(test)]` は `cargo test` 実行時だけコンパイルされるモジュール属性（本番バイナリには含まれない）。
/// `use super::*;` により、同一ファイル内の非公開（private）関数もそのままテストできる。
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_slug_accepts_normal_paths_and_blocks_traversal() {
        assert_eq!(normalize_slug(""), Some("index".to_string()));
        assert_eq!(normalize_slug("about.html"), Some("about".to_string()));
        assert_eq!(normalize_slug("dev/"), Some("dev/index".to_string()));
        assert_eq!(normalize_slug("../etc/passwd"), None);
        assert_eq!(normalize_slug(".env"), None);
        assert_eq!(normalize_slug("a\\b"), None);
    }

    #[test]
    fn markdown_renders_headings_and_links() {
        let html = render_markdown("# 見出し\n\n- [GitHub](https://github.com/)\n");
        assert!(html.contains("<h1>見出し</h1>"));
        assert!(html.contains("href=\"https://github.com/\""));
    }

    // ------------------------------------------------------------------
    // ここから下は HTTP ルーティング全体の自動テスト（`#[tokio::test]`）。
    // TCP ポートを実際に開く代わりに `tower::ServiceExt::oneshot()` を使って
    // メモリ上で `Router` に直接 HTTP リクエストを渡し、レスポンスを検証する。
    // ------------------------------------------------------------------

    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tempfile::TempDir;
    use tower::ServiceExt;

    /// テスト用の一時フォルダ（`content/`, `templates/layout.html`, `static/styles/`）を作り、
    /// `Router` と `TempDir` の組を返すヘルパー。`TempDir` がドロップされるとフォルダは自動消去される。
    fn setup_test_app() -> (Router, TempDir) {
        let dir = TempDir::new().expect("create temp dir");
        let root = dir.path();

        let content_dir = root.join("content");
        let dev_dir = content_dir.join("dev");
        let templates_dir = root.join("templates");
        let styles_dir = root.join("static/styles");
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&templates_dir).unwrap();
        fs::create_dir_all(&styles_dir).unwrap();

        fs::write(content_dir.join("index.md"), "# トップページ\n\nこんにちは。\n").unwrap();
        fs::write(content_dir.join("about.md"), "# このサイトについて\n\n紹介文。\n").unwrap();
        fs::write(dev_dir.join("index.md"), "# 開発メモ\n\n中身。\n").unwrap();
        fs::write(content_dir.join("menu.md"), "### メニュー\n\n- [Top](/)\n").unwrap();
        fs::write(styles_dir.join("homepage.css"), "body { color: #002; }\n").unwrap();
        // 本番の layout.html をそのままコピーしてテストする（テンプレート構文ミスも同時に検出できる）
        fs::copy("templates/layout.html", templates_dir.join("layout.html")).unwrap();

        let state = Arc::new(AppState {
            site_title: "Standard".to_string(),
            site_comment: "Test site".to_string(),
            author: "standard".to_string(),
            content_dir,
            template_path: templates_dir.join("layout.html"),
            styles_dir,
        });

        (build_app(state), dir)
    }

    /// `app` に 1 リクエストだけ流して「ステータスコード」と「ボディ文字列」を取り出す共通関数。
    async fn send_get(app: &Router, uri: &str) -> (StatusCode, String) {
        // `Router` は `.clone()` しても中身は軽量（内部で `Arc` 共有されている）なので毎回クローンして渡す。
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn http_routes_serve_pages_styles_and_block_traversal() {
        let (app, _guard) = setup_test_app();

        // 1. トップページ (`GET /`)
        let (status, html) = send_get(&app, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("<title>トップページ - Standard</title>"));
        assert!(html.contains("こんにちは。"));
        // テンプレートコメントが HTML に漏れ出ていないか確認
        assert!(!html.contains("このカッコ形式"));

        // 2. `.html` 付き個別ページ & サブディレクトリ末尾 `/`
        let (status, html) = send_get(&app, "/about.html").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("このサイトについて"));

        let (status, html) = send_get(&app, "/dev/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("開発メモ"));

        // 3. ページ一覧（`menu.md` は除外される）
        let (status, html) = send_get(&app, "/pagelist.html").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("/about.html"));
        assert!(!html.contains("menu.md"));

        // 4. CSS 静的配信 (`ServeDir`)
        let (status, css) = send_get(&app, "/styles/homepage.css").await;
        assert_eq!(status, StatusCode::OK);
        assert!(css.contains("color: #002"));

        // 5. 存在しないページ & パストラバーサル攻撃は 404 になる
        let (status, _) = send_get(&app, "/missing.html").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = send_get(&app, "/../Cargo.toml").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
