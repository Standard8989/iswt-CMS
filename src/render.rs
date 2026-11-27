//! HTML レンダリング・Markdown 変換・テンプレート差し込み担当モジュール。

use std::fs;

use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use minijinja::{Environment, Value, context};
use pulldown_cmark::{Options, Parser, html};

use crate::{
    AppState,
    auth::AdminSession,
    content::{PageSummary, collect_pages},
};

/// テンプレート (`templates/layout.html`) へ渡すページ描画用の設定一式。
pub struct LayoutPage<'a> {
    pub page_title: &'a str,
    pub content_html: &'a str,
    pub show_breadcrumbs: bool,
    pub status: StatusCode,
    pub session: Option<&'a AdminSession>,
    /// ログイン中の管理バーから「このページを編集」を直接開くためのスラッグ（該当時のみ Some）。
    pub edit_slug: Option<&'a str>,
}

/// `minijinja` を使って共通テンプレート (`templates/layout.html`) をレンダリングし、HTTP レスポンスにする。
pub fn render_layout(state: &AppState, page: LayoutPage<'_>) -> Response {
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
    let all_pages = collect_pages(&state.content_dir);
    let to_ctx = |p: &PageSummary| context!(url => p.url.as_str(), title => p.title.as_str());
    let recent_ctx: Vec<Value> = all_pages.iter().take(10).map(to_ctx).collect();
    let all_ctx: Vec<Value> = all_pages.iter().map(to_ctx).collect();

    let mut env = Environment::new();
    if env.add_template("layout.html", &template_src).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Invalid template syntax").into_response();
    }
    let Ok(tmpl) = env.get_template("layout.html") else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Template lookup failed").into_response();
    };

    // ログイン中なら管理バー表示と編集リンク・CSRF トークンをテンプレートへ渡す。
    let is_logged_in = page.session.is_some();
    let csrf_token = page
        .session
        .map(|s| s.csrf_token.as_str())
        .unwrap_or("");
    let edit_url = match page.edit_slug {
        Some("index") => Some("/_admin/edit".to_string()),
        Some(slug) => Some(format!("/_admin/edit/{slug}")),
        None => None,
    };

    let rendered = tmpl.render(context!(
        site_title => state.site_title.as_str(),
        site_comment => state.site_comment.as_str(),
        author => state.author.as_str(),
        page_title => page.page_title,
        show_breadcrumbs => page.show_breadcrumbs,
        menu_html => menu_html,
        content_html => page.content_html,
        recent_pages => recent_ctx,
        all_pages => all_ctx,
        is_logged_in => is_logged_in,
        csrf_token => csrf_token,
        edit_url => edit_url,
    ));

    match rendered {
        // `(StatusCode, Html<String>).into_response()` により、指定ステータスコードかつ
        // `Content-Type: text/html; charset=utf-8` 付きのレスポンスへ自動変換される。
        Ok(html) => (page.status, Html(html)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template render error: {err}"),
        )
            .into_response(),
    }
}

/// 共通レイアウト付きでシンプルなエラー／案内ボックス（`div.entry`）を描画して返すヘルパー。
pub fn render_message_page(
    state: &AppState,
    session: Option<&AdminSession>,
    status: StatusCode,
    title: &str,
    message: &str,
) -> Response {
    let body = format!(
        "<div class='entry'>\n<h2>{}</h2>\n<p>{}</p>\n</div>\n",
        escape_html(title),
        escape_html(message)
    );
    render_layout(
        state,
        LayoutPage {
            page_title: title,
            content_html: &body,
            show_breadcrumbs: true,
            status,
            session,
            edit_slug: None,
        },
    )
}

/// Markdown 先頭の最初の非空行が `# タイトル` であれば、その文字列をページタイトルとして抽出する。
pub fn extract_title(markdown: &str) -> Option<String> {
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
pub fn render_markdown(markdown: &str) -> String {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    let parser = Parser::new_ext(markdown, opts);
    let mut out = String::new();
    html::push_html(&mut out, parser);
    out
}

/// HTML 属性値・テキスト向けに特殊文字 5 種をエスケープする（XSS 防止用）。
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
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
