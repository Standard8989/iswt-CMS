//! HTML レンダリング・Markdown 変換・テンプレート差し込み担当モジュール。

use std::{fs, time::UNIX_EPOCH};

use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use minijinja::{Environment, context};
use pulldown_cmark::{Event, LinkType, Options, Parser, Tag, TagEnd, html};

use crate::{
    AppState,
    auth::AdminSession,
    blog::{
        render_calendar_html, render_search_box_html, render_tags_html,
        render_twitter_calendar_html, render_twitter_search_box_html, render_twitter_tags_html,
    },
    content::{PageSummary, collect_pages},
    counter::is_safe_counter_token,
};

/// `render_markdown_with_widgets` へ渡す描画コンテキスト。
pub struct WidgetContext<'a> {
    pub pages: &'a [PageSummary],
    pub calendar_ym: Option<(i32, u32)>,
}

/// 左ペイン (`content/menu.md`) が未作成の時に使うデフォルト Markdown。
pub const DEFAULT_LEFT_MARKDOWN: &str = "\
### メニュー\n\n\
- [トップページ](/)\n\
- [日記](/diary/)\n\
- [Twitter日記](/twitter/)\n\
- [検索](/search)\n\
- [ページ一覧](/pagelist.html)\n\n\
### サイト内検索\n\n\
{{search}}\n\n\
### 最近の更新\n\n\
{{recent}}\n\n\
### 最近の Twitter 日記\n\n\
{{twitter_recent:5}}\n";

/// 右ペイン (`content/right.md`) が未作成の時に使うデフォルト Markdown。
pub const DEFAULT_RIGHT_MARKDOWN: &str = "\
### カレンダー\n\n\
{{calendar}}\n\n\
### タグ\n\n\
{{tags}}\n\n\
### ページ一覧\n\n\
{{pagelist}}\n";

const DEFAULT_RECENT_LIMIT: usize = 10;
const MAX_RECENT_LIMIT: usize = 100;
const DEFAULT_COUNTER_NAME: &str = "standard-dev";
const DEFAULT_COUNTER_THEME: &str = "rule34";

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
    render_layout_for_page(state, page, None, "")
}

/// カレンダーの表示年月 (`?cal=YYYY-MM`) を指定して共通テンプレートをレンダリングする。
pub fn render_layout_for_month(
    state: &AppState,
    page: LayoutPage<'_>,
    calendar_ym: Option<(i32, u32)>,
) -> Response {
    render_layout_for_page(state, page, calendar_ym, "")
}

/// カレンダー表示年月とディレクトリ単位のサイト設定 (`dir_key`) を指定して描画する。
pub fn render_layout_for_page(
    state: &AppState,
    page: LayoutPage<'_>,
    calendar_ym: Option<(i32, u32)>,
    dir_key: &str,
) -> Response {
    // 開発中に `layout.html` を編集したら即反映されるよう、今はリクエスト毎に読み込んでいる。
    let Ok(template_src) = fs::read_to_string(&state.template_path) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Missing layout.html").into_response();
    };

    let site_meta = state.site_config.resolve(dir_key);
    let site_admin_url = if dir_key.is_empty() {
        "/_admin/site".to_string()
    } else {
        format!("/_admin/site?dir={}", crate::blog::url_encode(dir_key))
    };

    // 左右ペインおよび `{{recent}}` / `{{pagelist}}` / `{{calendar}}` 等で使う全ページ一覧を収集する。
    let all_pages = collect_pages(&state.content_dir);
    let widget_ctx = WidgetContext {
        pages: &all_pages,
        calendar_ym,
    };

    // 左ペイン (`content/menu.md`) と右ペイン (`content/right.md`) をまるごと Markdown＋ウィジェットで描画。
    // `.unwrap_or_else(...)` はファイルが無い／読めない時だけデフォルト文字列を作る遅延フォールバック。
    let left_md = fs::read_to_string(state.content_dir.join("menu.md"))
        .unwrap_or_else(|_| DEFAULT_LEFT_MARKDOWN.to_string());
    let right_md = fs::read_to_string(state.content_dir.join("right.md"))
        .unwrap_or_else(|_| DEFAULT_RIGHT_MARKDOWN.to_string());

    let left_html = render_markdown_with_widgets(&left_md, &widget_ctx);
    let right_html = render_markdown_with_widgets(&right_md, &widget_ctx);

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

    // 実際に描画する HTML にコードブロックや数式が含まれる時だけ CDN スクリプトを読み込む（通常ページは 0 JS のまま）。
    let has_code = page.content_html.contains("<pre><code")
        || left_html.contains("<pre><code")
        || right_html.contains("<pre><code");
    let has_math = page.content_html.contains("class=\"math ")
        || left_html.contains("class=\"math ")
        || right_html.contains("class=\"math ");

    // CSS 更新後にブラウザの古いキャッシュが残ってレイアウト崩れが起きないよう、更新時刻をクエリに付ける。
    let css_version = fs::metadata(state.styles_dir.join("homepage.css"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(1);
    let app_version = app_version_label();
    let layout_cfg = state.site_layout.get();
    let pane_mode_class = layout_cfg.pane_mode_class();

    let rendered = tmpl.render(context!(
        site_title => site_meta.site_title.as_str(),
        site_comment => site_meta.site_comment.as_str(),
        author => state.author.as_str(),
        app_version => app_version,
        page_title => page.page_title,
        show_breadcrumbs => page.show_breadcrumbs,
        left_html => left_html,
        right_html => right_html,
        content_html => page.content_html,
        is_logged_in => is_logged_in,
        csrf_token => csrf_token,
        edit_url => edit_url,
        site_admin_url => site_admin_url,
        left_pane_width => layout_cfg.left_pane_width.as_str(),
        right_pane_width => layout_cfg.right_pane_width.as_str(),
        pane_mode_class => pane_mode_class,
        has_code => has_code,
        has_math => has_math,
        css_version => css_version,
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

/// `Cargo.toml` のバージョンと `build.rs` が埋め込んだ Git 短縮ハッシュから表示用バージョン文字列を作る。
pub fn app_version_label() -> String {
    let pkg = env!("CARGO_PKG_VERSION");
    match option_env!("ISWT_GIT_HASH").filter(|s| !s.is_empty()) {
        Some(hash) => format!("v{pkg}+{hash}"),
        None => format!("v{pkg}"),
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

/// Markdown 本文中の独自差し込みタグ (`{{recent}}`, `{{pagelist}}`, `{{calendar}}`, `{{tags}}`, `{{search}}`, `{{moecounter}}`) を展開しつつ HTML 化する。
///
/// - コードブロック (```` ``` ```` / `~~~`) の中身は例示コードとしてそのまま残し、置換しない。
/// - `{{...}}` の単独行をブロックとして切り出してから前後の Markdown を `pulldown-cmark` に渡すため、
///   `<p><div>...</div></p>` のような不正な HTML 入れ子が起きない。
pub fn render_markdown_with_widgets(markdown: &str, ctx: &WidgetContext<'_>) -> String {
    let mut out = String::new();
    let mut md_buf = String::new();
    // `Option<char>`: 今フェンス型コードブロック内なら開始記号 (`'`' または `'~'`) を保持する。
    let mut in_fence: Option<char> = None;

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(marker) = fence_marker(trimmed) {
            in_fence = match in_fence {
                Some(open) if open == marker => None,
                Some(open) => Some(open),
                None => Some(marker),
            };
            md_buf.push_str(line);
            md_buf.push('\n');
            continue;
        }

        if in_fence.is_none()
            && let Some(widget_html) = try_render_widget_line(trimmed, ctx)
        {
            if !md_buf.is_empty() {
                out.push_str(&render_markdown(&md_buf));
                md_buf.clear();
            }
            out.push_str(&widget_html);
            continue;
        }

        md_buf.push_str(line);
        md_buf.push('\n');
    }

    if !md_buf.is_empty() {
        out.push_str(&render_markdown(&md_buf));
    }
    out
}

pub(crate) fn fence_marker(trimmed: &str) -> Option<char> {
    if trimmed.starts_with("```") {
        Some('`')
    } else if trimmed.starts_with("~~~") {
        Some('~')
    } else {
        None
    }
}

fn try_render_widget_line(trimmed: &str, ctx: &WidgetContext<'_>) -> Option<String> {
    // `strip_prefix` / `strip_suffix` は前後の一致文字だけ剥がし、一致しなければ `None` を返す。
    let inner = trimmed.strip_prefix("{{")?.strip_suffix("}}")?.trim();
    // 動画ウィジェット等は引数に `https://...`（コロンを含む URL）を渡すため、
    // 最初に 1 回だけ `:` で種別と残りを分離する。
    let (kind, rest_opt) = match inner.split_once(':') {
        Some((k, r)) => (k.trim(), Some(r.trim())),
        None => (inner, None),
    };

    match kind {
        "recent" => {
            let count = parse_optional_count_arg(rest_opt, DEFAULT_RECENT_LIMIT)?;
            // Twitter 日記は通常ページ一覧・最近の更新からは分離し、専用ウィジェット {{twitter_recent}} へ出す。
            let recent_pages: Vec<_> = ctx
                .pages
                .iter()
                .filter(|p| !p.slug.starts_with("twitter/"))
                .take(count)
                .cloned()
                .collect();
            Some(render_page_links(&recent_pages))
        }
        "twitter_recent" => {
            let count = parse_optional_count_arg(rest_opt, DEFAULT_RECENT_LIMIT)?;
            let mut twitter_pages: Vec<_> = ctx
                .pages
                .iter()
                .filter(|p| p.slug.starts_with("twitter/") && p.slug != "twitter/index")
                .cloned()
                .collect();
            twitter_pages.sort_by(|a, b| {
                b.twitter_date
                    .cmp(&a.twitter_date)
                    .then_with(|| b.modified.cmp(&a.modified))
            });
            twitter_pages.truncate(count);
            Some(render_page_links(&twitter_pages))
        }
        "pagelist" => {
            if rest_opt.is_some() {
                return None;
            }
            let regular_pages: Vec<_> = ctx
                .pages
                .iter()
                .filter(|p| !p.slug.starts_with("twitter/"))
                .cloned()
                .collect();
            Some(render_page_links(&regular_pages))
        }
        "calendar" => {
            let ym = parse_calendar_ym_arg(rest_opt, ctx.calendar_ym)?;
            Some(render_calendar_html(ctx.pages, ym))
        }
        "twitter_calendar" => {
            let ym = parse_calendar_ym_arg(rest_opt, ctx.calendar_ym)?;
            Some(render_twitter_calendar_html(ctx.pages, ym))
        }
        "tags" => {
            if rest_opt.is_some() {
                return None;
            }
            Some(render_tags_html(ctx.pages))
        }
        "twitter_tags" => {
            if rest_opt.is_some() {
                return None;
            }
            Some(render_twitter_tags_html(ctx.pages))
        }
        "search" => {
            if rest_opt.is_some() {
                return None;
            }
            Some(render_search_box_html())
        }
        "twitter_search" => {
            if rest_opt.is_some() {
                return None;
            }
            Some(render_twitter_search_box_html())
        }
        "moecounter" => {
            let mut parts = rest_opt.into_iter().flat_map(|r| r.split(':')).map(str::trim);
            let name = parts
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_COUNTER_NAME);
            let theme = parts
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_COUNTER_THEME);
            if parts.next().is_some() {
                return None;
            }
            if !is_safe_counter_token(name) || !is_safe_counter_token(theme) {
                return None;
            }
            // 自前の重複防止付き SVG エンドポイント (`/_counter/{name}.svg`) を呼び出す。
            // `static/counter/<theme>/0..9.{gif,png}` を置けばアニメーション GIF 埋め込み SVG、
            // 未配置でもレトロ 2000 年代風デジタル SVG カウンターがそのまま返る。
            Some(format!(
                "<div class=\"counter\"><object type=\"image/svg+xml\" data=\"/_counter/{}.svg?theme={}\" aria-label=\"アクセスカウンター\">アクセスカウンター</object></div>\n",
                escape_html(name),
                escape_html(theme)
            ))
        }
        "youtube" => render_youtube_embed(rest_opt?),
        "nicovideo" | "nico" => render_nicovideo_embed(rest_opt?),
        _ => None,
    }
}

fn parse_optional_count_arg(rest_opt: Option<&str>, default_count: usize) -> Option<usize> {
    match rest_opt {
        Some(raw) => {
            if raw.contains(':') {
                return None;
            }
            Some(raw.parse::<usize>().ok()?.clamp(1, MAX_RECENT_LIMIT))
        }
        None => Some(default_count),
    }
}

fn parse_calendar_ym_arg(
    rest_opt: Option<&str>,
    default_ym: Option<(i32, u32)>,
) -> Option<Option<(i32, u32)>> {
    match rest_opt {
        Some(raw) => {
            if raw.contains(':') {
                return None;
            }
            Some(Some(crate::blog::parse_year_month(Some(raw))?))
        }
        None => Some(default_ym),
    }
}

fn is_valid_youtube_id(id: &str) -> bool {
    id.len() == 11
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn normalize_nicovideo_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 24 || !trimmed.is_ascii() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let is_prefixed = bytes.len() >= 3
        && bytes[0].is_ascii_lowercase()
        && bytes[1].is_ascii_lowercase()
        && bytes[2..].iter().all(|b| b.is_ascii_digit());
    let is_numeric = !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit());
    if is_prefixed || is_numeric {
        Some(lower)
    } else {
        None
    }
}

fn split_embed_url<'a>(
    raw: &'a str,
    allowed_hosts: &[&str],
) -> Option<(String, &'a str, &'a str, &'a str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.contains("://") || trimmed.starts_with("javascript:") || trimmed.starts_with("data:") {
        return None;
    } else {
        trimmed
    };

    let (before_frag, frag) = match without_scheme.split_once('#') {
        Some((a, b)) => (a, b),
        None => (without_scheme, ""),
    };
    let (host_and_path, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let (host_raw, path) = match host_and_path.find('/') {
        Some(idx) => (&host_and_path[..idx], &host_and_path[idx..]),
        None => (host_and_path, "/"),
    };
    let host = host_raw.to_ascii_lowercase();
    if !allowed_hosts.iter().any(|h| *h == host) {
        return None;
    }
    Some((host, path, query, frag))
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case(key)
        {
            return Some(v);
        }
    }
    None
}

fn parse_video_timestamp_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs = s.parse::<u64>().ok()?;
        return (secs > 0).then_some(secs);
    }
    let mut total: u64 = 0;
    let mut num_buf: u64 = 0;
    let mut saw_digit = false;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            saw_digit = true;
            num_buf = num_buf.checked_mul(10)?.checked_add(u64::from(d))?;
            continue;
        }
        if !saw_digit {
            return None;
        }
        let mult = match ch.to_ascii_lowercase() {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        total = total.checked_add(num_buf.checked_mul(mult)?)?;
        num_buf = 0;
        saw_digit = false;
    }
    if saw_digit {
        total = total.checked_add(num_buf)?;
    }
    (total > 0).then_some(total)
}

fn parse_youtube_embed_spec(raw: &str) -> Option<(String, Option<u64>)> {
    let trimmed = raw.trim();
    if is_valid_youtube_id(trimmed) {
        return Some((trimmed.to_string(), None));
    }
    const YT_HOSTS: &[&str] = &[
        "youtu.be",
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtube-nocookie.com",
        "www.youtube-nocookie.com",
    ];
    let (host, path, query, frag) = split_embed_url(trimmed, YT_HOSTS)?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let candidate_id = if host == "youtu.be" {
        segments.first().copied()?
    } else if matches!(segments.first().copied(), Some("watch")) {
        query_param(query, "v")?
    } else if matches!(
        segments.first().copied(),
        Some("embed" | "shorts" | "live" | "v")
    ) {
        segments.get(1).copied()?
    } else {
        return None;
    };
    if !is_valid_youtube_id(candidate_id) {
        return None;
    }
    let start_secs = query_param(query, "start")
        .or_else(|| query_param(query, "t"))
        .or_else(|| query_param(frag, "t"))
        .and_then(parse_video_timestamp_secs);
    Some((candidate_id.to_string(), start_secs))
}

fn parse_nicovideo_embed_spec(raw: &str) -> Option<(String, Option<u64>)> {
    let trimmed = raw.trim();
    if let Some(id) = normalize_nicovideo_id(trimmed) {
        return Some((id, None));
    }
    const NICO_HOSTS: &[&str] = &[
        "nico.ms",
        "nicovideo.jp",
        "www.nicovideo.jp",
        "sp.nicovideo.jp",
        "embed.nicovideo.jp",
    ];
    let (host, path, query, _) = split_embed_url(trimmed, NICO_HOSTS)?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let candidate = if host == "nico.ms" {
        segments.first().copied()?
    } else if matches!(segments.first().copied(), Some("watch")) {
        segments.get(1).copied()?
    } else {
        return None;
    };
    let id = normalize_nicovideo_id(candidate)?;
    let from_secs = query_param(query, "from").and_then(parse_video_timestamp_secs);
    Some((id, from_secs))
}

fn render_youtube_embed(raw: &str) -> Option<String> {
    let (id, start_secs) = parse_youtube_embed_spec(raw)?;
    let src = match start_secs {
        Some(secs) => format!("https://www.youtube.com/embed/{id}?start={secs}&rel=0"),
        None => format!("https://www.youtube.com/embed/{id}?rel=0"),
    };
    // YouTube 埋め込みの Error 153 回避のため `referrerpolicy="strict-origin-when-cross-origin"` を明示する。
    Some(format!(
        "<div class=\"video-embed video-embed-youtube\">\n\
         <iframe src=\"{src}\" title=\"YouTube video player\" referrerpolicy=\"strict-origin-when-cross-origin\" allow=\"accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share\" allowfullscreen loading=\"lazy\"></iframe>\n\
         </div>\n"
    ))
}

fn render_nicovideo_embed(raw: &str) -> Option<String> {
    let (id, from_secs) = parse_nicovideo_embed_spec(raw)?;
    let src = match from_secs {
        Some(secs) => format!("https://embed.nicovideo.jp/watch/{id}?from={secs}"),
        None => format!("https://embed.nicovideo.jp/watch/{id}"),
    };
    Some(format!(
        "<div class=\"video-embed video-embed-nicovideo\">\n\
         <iframe src=\"{src}\" title=\"ニコニコ動画プレイヤー\" referrerpolicy=\"strict-origin-when-cross-origin\" allow=\"autoplay; fullscreen; picture-in-picture\" allowfullscreen loading=\"lazy\"></iframe>\n\
         </div>\n"
    ))
}

fn render_page_links(pages: &[PageSummary]) -> String {
    let mut html = String::from("<div class=\"recent\">\n");
    for page in pages {
        html.push_str(&format!(
            "<div class=\"recent-item\"><a href=\"{}\">{}</a></div>\n",
            escape_html(&page.url),
            escape_html(&page.title)
        ));
    }
    html.push_str("</div>\n");
    html
}

/// `pulldown-cmark` で Markdown 文字列を HTML 文字列に変換する。
///
/// - 単独の画像 (`![alt](url)`) は縮小表示からクリックで元解像度を開けるよう `<a href="url">` で包む
///   （すでに `[![alt](url)](link)` のようにリンク内にある画像や危険なスキームは対象外）。
///
/// Note: `pulldown-cmark` は Markdown 中の生 HTML タグをそのまま出力する仕様のため、
/// 信頼できない投稿（将来の BBS 等）を扱う際は `ammonia` クレート等でのサニタイズが必要になる。
pub fn render_markdown(markdown: &str) -> String {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);
    // `$...$` と `$$...$$` を数式としてパースし、`_` や `*` が斜体として壊れるのを防ぐ。
    opts.insert(Options::ENABLE_MATH);

    let parser = Parser::new_ext(markdown, opts);
    // `pulldown-cmark` は開始タグ・本文・終了タグをイベント列として順に流す（C# の XmlReader / イテレータに近い仕組み）。
    // `Tag::Image` の前後に `Tag::Link` を差し込んでから `push_html` に渡すことで、URL エスケープや alt 処理もライブラリに任せられる。
    let mut events = Vec::new();
    let mut link_depth: usize = 0;
    let mut image_depth: usize = 0;
    let mut auto_linked_image = false;

    for event in parser {
        match event {
            Event::Start(Tag::Link { .. }) => {
                link_depth += 1;
                events.push(event);
            }
            Event::End(TagEnd::Link) => {
                link_depth = link_depth.saturating_sub(1);
                events.push(event);
            }
            Event::Start(Tag::Image {
                ref dest_url,
                ref title,
                ..
            }) => {
                if link_depth == 0 && image_depth == 0 && is_safe_image_link_url(dest_url) {
                    let link_title = if title.is_empty() {
                        "クリックで原寸表示".into()
                    } else {
                        title.clone()
                    };
                    events.push(Event::Start(Tag::Link {
                        link_type: LinkType::Inline,
                        dest_url: dest_url.clone(),
                        title: link_title,
                        id: "".into(),
                    }));
                    auto_linked_image = true;
                }
                image_depth += 1;
                events.push(event);
            }
            Event::End(TagEnd::Image) => {
                image_depth = image_depth.saturating_sub(1);
                events.push(event);
                if image_depth == 0 && auto_linked_image {
                    events.push(Event::End(TagEnd::Link));
                    auto_linked_image = false;
                }
            }
            other => events.push(other),
        }
    }

    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    out
}

/// 画像クリック時の自動リンク先として安全な URL（相対パスまたは `http:` / `https:`）かを判定する。
fn is_safe_image_link_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let before_path = trimmed.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((scheme, _)) = before_path.split_once(':') {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    } else {
        true
    }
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
