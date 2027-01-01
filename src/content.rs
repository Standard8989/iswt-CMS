//! Markdown コンテンツ管理モジュール（パス安全検証・一覧収集・アトミック書き込み・編集/削除/日記）。

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use axum::{
    extract::{Form, Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use chrono::Local;
use serde::Deserialize;
use tempfile::NamedTempFile;
use tower_cookies::Cookies;

use crate::{
    AppState,
    auth::{AdminSession, current_session, require_admin, verify_csrf},
    blog::{
        CalendarQuery, DiarySlugPart, extract_diary_date_from_stem, extract_diary_slug_suffix,
        extract_tags_from_markdown, format_tags_comment, parse_diary_slug_part, parse_tags,
        parse_year_month, render_page_meta_bar_for, render_tags_html, render_twitter_tags_html,
        split_diary_meta_and_body, strip_leading_h1_and_tag_comments,
    },
    render::{
        DEFAULT_LEFT_MARKDOWN, DEFAULT_RIGHT_MARKDOWN, LayoutPage, WidgetContext, escape_html,
        extract_title, render_layout, render_layout_for_month, render_layout_for_page,
        render_markdown_with_widgets, render_message_page,
    },
    site::dir_key_from_content_path,
    upload::render_editor_attachment_panel,
};

/// サイト内の各 Markdown 記事・ページの要約＆検索・カレンダー・タグ用メタデータ。
#[derive(Clone, Debug)]
pub struct PageSummary {
    pub slug: String,
    pub url: String,
    pub title: String,
    pub tags: Vec<String>,
    /// `content/diary/...` 配下かつ日付付きの記事なら `Some("YYYY-MM-DD")`。
    pub diary_date: Option<String>,
    /// `content/twitter/...` 配下かつ日付付きの記事なら `Some("YYYY-MM-DD")`。
    pub twitter_date: Option<String>,
    pub body_text: String,
    pub modified: SystemTime,
}

impl PageSummary {
    /// 日記または Twitter 日記の投稿日 (`YYYY-MM-DD`) を返す。
    pub fn post_date(&self) -> Option<&str> {
        self.diary_date.as_deref().or(self.twitter_date.as_deref())
    }
}

/// 同一ファイルシステム上で一時ファイルへ書き込み＋`sync_all`＋`rename`（`persist`）を行い、
/// 書き込み途中のクラッシュや同時アクセスでファイルが壊れるのを防ぐアトミック書き込みヘルパー。
pub fn write_atomic(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent_dir = target.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent_dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

/// リクエストパスを安全なコンテンツスラッグへ正規化し、パストラバーサル等を遮断する。
///
/// 戻り値 `Option<String>`: 正常なら `Some("...")`、危険・不正なパスなら `None`。
/// 例: `"about.html"` -> `Some("about")`, `"dev/"` -> `Some("dev/index")`, `"../etc"` -> `None`
pub fn normalize_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some("index".to_string());
    }

    let had_trailing_slash = trimmed.ends_with('/');
    let without_suffix = trimmed
        .trim_end_matches('/')
        .strip_suffix(".html")
        .unwrap_or_else(|| trimmed.trim_end_matches('/'));

    let mut parts = Vec::new();
    for seg in without_suffix.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return None;
        }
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

/// 作成・保存・削除の対象として許可する安全なスラッグかを検査する。
/// システム予約ルート (`_admin`, `styles`, `data`, `pagelist`) や空白・制御文字を拒否する。
pub fn normalize_writable_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".md");
    let slug = normalize_slug(trimmed)?;
    let first = slug.split('/').next().unwrap_or("");
    if matches!(first, "_admin" | "styles" | "data" | "pagelist") {
        return None;
    }
    if slug.split('/').any(|seg| {
        seg.starts_with('_')
            || seg.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '<' | '>'))
    }) {
        return None;
    }
    Some(slug)
}

/// スラッグに対応する `.md` ファイルの実パスを解決する（`{slug}.md` 優先、無ければ `{slug}/index.md`）。
pub fn resolve_content_file(content_dir: &Path, slug: &str) -> Option<PathBuf> {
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

/// スラッグをサイト上の公開 URL へ変換する。
pub fn slug_to_url(slug: &str) -> String {
    if slug == "index" {
        "/".to_string()
    } else if let Some(prefix) = slug.strip_suffix("/index") {
        format!("/{prefix}/")
    } else {
        format!("/{slug}.html")
    }
}

/// `content_dir` 配下の全ページを収集し、更新日時の新しい順（同時刻なら URL 昇順）で返す。
pub fn collect_pages(content_dir: &Path) -> Vec<PageSummary> {
    let mut out = Vec::new();
    collect_pages_recursive(content_dir, content_dir, &mut out);
    out.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.url.cmp(&b.url)));
    out
}

fn collect_pages_recursive(root: &Path, dir: &Path, out: &mut Vec<PageSummary>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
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
        if path.parent() == Some(root)
            && matches!(name_str.as_ref(), "menu.md" | "right.md" | "pagelist.md")
        {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_no_ext = rel.with_extension("");
        let slug = rel_no_ext.to_string_lossy().replace('\\', "/");
        let url = slug_to_url(&slug);

        let body_text = fs::read_to_string(&path).unwrap_or_default();
        let title = extract_title(&body_text).unwrap_or_else(|| slug.clone());
        let tags = extract_tags_from_markdown(&body_text);
        let diary_date = slug
            .strip_prefix("diary/")
            .and_then(extract_diary_date_from_stem);
        let twitter_date = slug
            .strip_prefix("twitter/")
            .and_then(extract_diary_date_from_stem);
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        out.push(PageSummary {
            slug,
            url,
            title,
            tags,
            diary_date,
            twitter_date,
            body_text,
            modified,
        });
    }
}

#[derive(Deserialize)]
pub struct DiaryIndexQuery {
    pub date: Option<String>,
    pub tag: Option<String>,
    pub month: Option<String>,
    pub cal: Option<String>,
    pub page: Option<String>,
    pub comment: Option<String>,
    pub comment_err: Option<String>,
}

// ------------------------------------------------------------------
// 公開ページの閲覧ハンドラ
// ------------------------------------------------------------------

/// `GET /` — トップページ (`content/index.md`) の描画。
pub async fn show_index(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(cal_q): Query<CalendarQuery>,
) -> Response {
    let session = current_session(&state, &cookies);
    let cal_ym = parse_year_month(cal_q.cal.as_deref());
    render_markdown_page(&state, session.as_ref(), "index", false, cal_ym, None, None).await
}

/// `GET /{*path}` — 個別 Markdown ページ（または `/diary/` 一覧フォールバック）の描画。
pub async fn show_page(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    AxumPath(raw_path): AxumPath<String>,
    Query(query): Query<DiaryIndexQuery>,
) -> Response {
    let session = current_session(&state, &cookies);
    let cal_ym = parse_year_month(query.cal.as_deref());
    let Some(slug) = normalize_slug(&raw_path) else {
        return render_not_found(&state, session.as_ref(), &raw_path, cal_ym).await;
    };

    // `/diary` または `/diary/` にアクセスした時、`content/diary/index.md` が無ければ
    // 自動的に日記エントリ (`content/diary/*.md`) の日付降順まとめページを描画する。
    if (slug == "diary" || slug == "diary/index")
        && resolve_content_file(&state.content_dir, &slug).is_none()
    {
        return render_diary_index(&state, session.as_ref(), &query, cal_ym);
    }

    // `/twitter` または `/twitter/` にアクセスした時、`content/twitter/index.md` が無ければ
    // 自動的に Twitter 日記エントリ (`content/twitter/*.md`) の日付降順まとめページを描画する。
    if (slug == "twitter" || slug == "twitter/index")
        && resolve_content_file(&state.content_dir, &slug).is_none()
    {
        return render_twitter_index(&state, session.as_ref(), &query, cal_ym);
    }

    render_markdown_page(
        &state,
        session.as_ref(),
        &slug,
        true,
        cal_ym,
        query.comment.as_deref(),
        query.comment_err.as_deref(),
    )
    .await
}

/// `GET /pagelist`, `GET /pagelist.html` — サイト内ページ一覧の描画（Twitter 日記は専用コーナーへ分離）。
pub async fn show_pagelist(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(cal_q): Query<CalendarQuery>,
) -> Response {
    let session = current_session(&state, &cookies);
    let cal_ym = parse_year_month(cal_q.cal.as_deref());
    let pages = collect_pages(&state.content_dir);
    let mut body = String::from("<h1>ページ一覧</h1>\n<ul>\n");
    for page in pages.iter().filter(|p| !p.slug.starts_with("twitter/")) {
        body.push_str(&format!(
            "  <li><a href=\"{}\">{}</a></li>\n",
            escape_html(&page.url),
            escape_html(&page.title)
        ));
    }
    body.push_str("</ul>\n");

    render_layout_for_month(
        &state,
        LayoutPage {
            page_title: "ページ一覧",
            content_html: &body,
            show_breadcrumbs: true,
            status: StatusCode::OK,
            session: session.as_ref(),
            edit_slug: None,
        },
        cal_ym,
    )
}

async fn render_markdown_page(
    state: &AppState,
    session: Option<&AdminSession>,
    slug: &str,
    show_breadcrumbs: bool,
    cal_ym: Option<(i32, u32)>,
    comment_status: Option<&str>,
    comment_err: Option<&str>,
) -> Response {
    let Some(md_path) = resolve_content_file(&state.content_dir, slug) else {
        return render_not_found(state, session, slug, cal_ym).await;
    };

    let Ok(markdown) = fs::read_to_string(&md_path) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to read page").into_response();
    };

    let page_title = extract_title(&markdown).unwrap_or_else(|| slug.to_string());
    let all_pages = collect_pages(&state.content_dir);
    let ctx = WidgetContext {
        pages: &all_pages,
        calendar_ym: cal_ym,
    };

    let tags = extract_tags_from_markdown(&markdown);
    let diary_stem = slug.strip_prefix("diary/");
    let twitter_stem = slug.strip_prefix("twitter/");
    let post_date = diary_stem
        .and_then(extract_diary_date_from_stem)
        .or_else(|| twitter_stem.and_then(extract_diary_date_from_stem));
    let meta_bar = render_page_meta_bar_for(
        post_date.as_deref(),
        &tags,
        if session.is_some() { diary_stem } else { None },
        twitter_stem.is_some(),
    );

    let mut content_html = meta_bar;
    content_html.push_str(&render_markdown_with_widgets(&markdown, &ctx));
    content_html.push_str(&crate::comments::render_comments_section(
        state,
        slug,
        session,
        comment_status,
        comment_err,
    ));
    let dir_key = dir_key_from_content_path(&state.content_dir, &md_path);

    render_layout_for_page(
        state,
        LayoutPage {
            page_title: &page_title,
            content_html: &content_html,
            show_breadcrumbs,
            status: StatusCode::OK,
            session,
            edit_slug: Some(slug),
        },
        cal_ym,
        &dir_key,
    )
}

async fn render_not_found(
    state: &AppState,
    session: Option<&AdminSession>,
    label: &str,
    cal_ym: Option<(i32, u32)>,
) -> Response {
    let mut body = format!(
        "<div class='entry'>\n<h2>404 Not Found</h2>\n<p>ページ <code>{}</code> が見つかりませんでした。</p>\n",
        escape_html(label)
    );
    // 管理者としてログイン中かつ作成可能なスラッグなら「新規作成」リンクを出す。
    if session.is_some()
        && let Some(writable) = normalize_writable_slug(label)
    {
        body.push_str(&format!(
            "<p><a href=\"/_admin/new?slug={}\">このページ ({}) を新規作成する</a></p>\n",
            escape_html(&writable),
            escape_html(&writable)
        ));
    }
    body.push_str("</div>\n");

    render_layout_for_month(
        state,
        LayoutPage {
            page_title: "Not Found",
            content_html: &body,
            show_breadcrumbs: true,
            status: StatusCode::NOT_FOUND,
            session,
            edit_slug: None,
        },
        cal_ym,
    )
}

/// `content/diary/*.md` を日付降順・同日内は更新順で並べて `div.entry` 枠で表示するブログ／日記一覧ページ。
struct DatedSectionConfig {
    prefix: &'static str,
    index_slug: &'static str,
    base_url: &'static str,
    dir_key: &'static str,
    page_title: &'static str,
    heading: &'static str,
    admin_href: &'static str,
    admin_label: &'static str,
    empty_message: &'static str,
    allow_blog_edit: bool,
}

fn render_diary_index(
    state: &AppState,
    session: Option<&AdminSession>,
    query: &DiaryIndexQuery,
    cal_ym: Option<(i32, u32)>,
) -> Response {
    render_dated_section_index(
        state,
        session,
        query,
        cal_ym,
        DatedSectionConfig {
            prefix: "diary/",
            index_slug: "diary/index",
            base_url: "/diary/",
            dir_key: "diary",
            page_title: "日記",
            heading: "日記・技術メモ",
            admin_href: "/_admin/diary",
            admin_label: "新しい記事を書く",
            empty_message: "該当する日記・記事はまだありません。",
            allow_blog_edit: true,
        },
    )
}

fn render_twitter_index(
    state: &AppState,
    session: Option<&AdminSession>,
    query: &DiaryIndexQuery,
    cal_ym: Option<(i32, u32)>,
) -> Response {
    render_dated_section_index(
        state,
        session,
        query,
        cal_ym,
        DatedSectionConfig {
            prefix: "twitter/",
            index_slug: "twitter/index",
            base_url: "/twitter/",
            dir_key: "twitter",
            page_title: "Twitter 日記",
            heading: "Twitter 日記",
            admin_href: "/_admin/twitter",
            admin_label: "Twitter 日記管理・手動生成",
            empty_message: "該当する Twitter 日記はまだありません。",
            allow_blog_edit: false,
        },
    )
}

const DATED_INDEX_PAGE_SIZE: usize = 20;

fn build_dated_index_url(
    base_url: &str,
    date_filter: Option<&str>,
    month_filter: Option<&str>,
    tag_filter: Option<&str>,
    cal_param: Option<&str>,
    page: usize,
) -> String {
    let mut params = Vec::new();
    if let Some(d) = date_filter {
        params.push(format!("date={}", crate::blog::url_encode(d)));
    }
    if let Some(m) = month_filter {
        params.push(format!("month={}", crate::blog::url_encode(m)));
    }
    if let Some(t) = tag_filter {
        params.push(format!("tag={}", crate::blog::url_encode(t)));
    }
    if let Some(c) = cal_param {
        params.push(format!("cal={}", crate::blog::url_encode(c)));
    }
    if page > 1 {
        params.push(format!("page={page}"));
    }
    if params.is_empty() {
        base_url.to_string()
    } else {
        format!("{base_url}?{}", params.join("&"))
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pagination_nav(
    base_url: &str,
    date_filter: Option<&str>,
    month_filter: Option<&str>,
    tag_filter: Option<&str>,
    cal_param: Option<&str>,
    current_page: usize,
    total_pages: usize,
    total_items: usize,
    start_idx: usize,
    end_idx: usize,
) -> String {
    if total_pages <= 1 {
        return String::new();
    }

    let make_url = |p: usize| {
        escape_html(&build_dated_index_url(
            base_url,
            date_filter,
            month_filter,
            tag_filter,
            cal_param,
            p,
        ))
    };

    let mut html = String::from("<nav class=\"pagination\" aria-label=\"ページ送り\">\n");
    if current_page > 1 {
        html.push_str(&format!(
            "<a href=\"{}\">&laquo; 前へ</a>",
            make_url(current_page - 1)
        ));
    }

    let mut prev_shown = 0usize;
    for p in 1..=total_pages {
        let show = p == 1
            || p == total_pages
            || (p >= current_page.saturating_sub(2) && p <= current_page + 2);
        if !show {
            continue;
        }
        if prev_shown > 0 && p > prev_shown + 1 {
            html.push_str("<span class=\"page-gap\">&hellip;</span>");
        }
        if p == current_page {
            html.push_str(&format!("<strong class=\"page-current\">{p}</strong>"));
        } else {
            html.push_str(&format!("<a href=\"{}\">{p}</a>", make_url(p)));
        }
        prev_shown = p;
    }

    if current_page < total_pages {
        html.push_str(&format!(
            "<a href=\"{}\">次へ &raquo;</a>",
            make_url(current_page + 1)
        ));
    }
    html.push_str(&format!(
        " <small class=\"page-range\">（全 {total_items} 件 / {}〜{} 件目）</small>\n</nav>\n",
        start_idx + 1,
        end_idx
    ));
    html
}

fn render_dated_section_index(
    state: &AppState,
    session: Option<&AdminSession>,
    query: &DiaryIndexQuery,
    cal_ym: Option<(i32, u32)>,
    cfg: DatedSectionConfig,
) -> Response {
    let all_pages = collect_pages(&state.content_dir);
    let date_filter = query.date.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let month_filter = query.month.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let tag_filter = query.tag.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let mut entries: Vec<&PageSummary> = all_pages
        .iter()
        .filter(|p| p.slug.starts_with(cfg.prefix) && p.slug != cfg.index_slug)
        .filter(|p| {
            if let Some(d) = date_filter
                && p.post_date() != Some(d)
            {
                return false;
            }
            if let Some(m) = month_filter
                && !p.post_date().is_some_and(|d| d.starts_with(m))
            {
                return false;
            }
            if let Some(tag) = tag_filter
                && !p.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
            {
                return false;
            }
            true
        })
        .collect();

    entries.sort_by(|a, b| {
        b.post_date()
            .cmp(&a.post_date())
            .then_with(|| b.modified.cmp(&a.modified))
            .then_with(|| b.slug.cmp(&a.slug))
    });

    let ctx = WidgetContext {
        pages: &all_pages,
        calendar_ym: cal_ym,
    };

    let mut body = format!("<h1>{}</h1>\n", escape_html(cfg.heading));
    if session.is_some() {
        body.push_str(&format!(
            "<p><a href=\"{}\">{}</a></p>\n",
            escape_html(cfg.admin_href),
            escape_html(cfg.admin_label),
        ));
    }

    let mut filters = Vec::new();
    if let Some(d) = date_filter {
        filters.push(format!("日付: {}", escape_html(d)));
    }
    if let Some(m) = month_filter {
        filters.push(format!("月: {}", escape_html(m)));
    }
    if let Some(t) = tag_filter {
        filters.push(format!("タグ: {}", escape_html(t)));
    }
    if !filters.is_empty() {
        body.push_str(&format!(
            "<p>絞り込み中（{}） — <a href=\"{}\">すべて表示</a></p>\n",
            filters.join(" / "),
            escape_html(cfg.base_url),
        ));
    }

    let section_only: Vec<PageSummary> = all_pages
        .iter()
        .filter(|p| p.slug.starts_with(cfg.prefix) && p.slug != cfg.index_slug)
        .cloned()
        .collect();
    let is_twitter_section = cfg.prefix == "twitter/";

    if entries.is_empty() {
        body.push_str(&format!("<p>{}</p>\n", escape_html(cfg.empty_message)));
    } else {
        let total_items = entries.len();
        let total_pages = total_items.div_ceil(DATED_INDEX_PAGE_SIZE);
        let requested_page = query
            .page
            .as_deref()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&p| p >= 1)
            .unwrap_or(1);
        let current_page = requested_page.min(total_pages);
        let start_idx = (current_page - 1) * DATED_INDEX_PAGE_SIZE;
        let end_idx = (start_idx + DATED_INDEX_PAGE_SIZE).min(total_items);
        let cal_param = query
            .cal
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let pagination_html = render_pagination_nav(
            cfg.base_url,
            date_filter,
            month_filter,
            tag_filter,
            cal_param,
            current_page,
            total_pages,
            total_items,
            start_idx,
            end_idx,
        );
        body.push_str(&pagination_html);

        for page in &entries[start_idx..end_idx] {
            let stem = if cfg.allow_blog_edit {
                page.slug.strip_prefix(cfg.prefix)
            } else {
                None
            };
            let meta = render_page_meta_bar_for(
                page.post_date(),
                &page.tags,
                if session.is_some() { stem } else { None },
                is_twitter_section,
            );
            let clean_body = strip_leading_h1_and_tag_comments(&page.body_text);
            let entry_html = render_markdown_with_widgets(&clean_body, &ctx);
            body.push_str(&format!(
                "<div class='entry'>\n<h2><a href=\"{}\">{}</a></h2>\n{}\n{}\n</div>\n",
                escape_html(&page.url),
                escape_html(&page.title),
                meta,
                entry_html
            ));
        }

        body.push_str(&pagination_html);
    }

    if !section_only.is_empty() {
        body.push_str("<h2>タグ一覧</h2>\n");
        if is_twitter_section {
            body.push_str(&render_twitter_tags_html(&section_only));
        } else {
            body.push_str(&render_tags_html(&section_only));
        }
    }

    render_layout_for_page(
        state,
        LayoutPage {
            page_title: cfg.page_title,
            content_html: &body,
            show_breadcrumbs: true,
            status: StatusCode::OK,
            session,
            edit_slug: None,
        },
        cal_ym,
        cfg.dir_key,
    )
}

// ------------------------------------------------------------------
// 管理者用 作成・編集・削除・日記フォームハンドラ
// ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewPageQuery {
    slug: Option<String>,
}

#[derive(Deserialize)]
pub struct SavePageForm {
    csrf_token: String,
    slug: String,
    markdown: String,
    /// `1` なら新規作成モード（既存ファイルの上書きを防ぐため確認）。
    is_new: Option<String>,
}

#[derive(Deserialize)]
pub struct DeletePageForm {
    csrf_token: String,
    slug: String,
}

#[derive(Deserialize)]
pub struct DiaryQuery {
    pub entry: Option<String>,
    pub date: Option<String>,
}

#[derive(Deserialize)]
pub struct DiarySaveForm {
    csrf_token: String,
    date: String,
    slug: Option<String>,
    tags: Option<String>,
    existing_stem: Option<String>,
    title: String,
    body: String,
}

fn is_sidebar_slug(slug: &str) -> bool {
    matches!(slug, "menu" | "right")
}

fn is_protected_slug(slug: &str) -> bool {
    slug == "index" || is_sidebar_slug(slug)
}

fn render_editor_page(
    state: &AppState,
    session: &AdminSession,
    slug: &str,
    markdown: &str,
    is_new: bool,
    error_msg: Option<&str>,
) -> Response {
    let heading = if is_new {
        "新規ページ作成".to_string()
    } else if slug == "menu" {
        "左ペイン編集 (menu.md)".to_string()
    } else if slug == "right" {
        "右ペイン編集 (right.md)".to_string()
    } else {
        format!("ページ編集: {slug}")
    };

    let mut body = format!("<div class='entry'>\n<h2>{}</h2>\n", escape_html(&heading));
    if let Some(err) = error_msg {
        body.push_str(&format!(
            "<div class='notice error'>{}</div>\n",
            escape_html(err)
        ));
    }

    body.push_str("<form class='cms-form' method='post' action='/_admin/save'>\n");
    body.push_str(&format!(
        "<input type='hidden' name='csrf_token' value='{}'>\n",
        escape_html(&session.csrf_token)
    ));
    if is_new {
        body.push_str("<input type='hidden' name='is_new' value='1'>\n");
        body.push_str(&format!(
            "<p><label for='slug'>ページパス（スラッグ）:</label><br>\n\
             <input id='slug' name='slug' type='text' size='40' value='{}' placeholder='例: about または dev/memo' required><br>\n\
             <small><code>about</code> と入れると <code>content/about.md</code>（URL: <code>/about.html</code>）として保存されます。</small></p>\n",
            escape_html(slug)
        ));
    } else {
        let preview_url = if is_sidebar_slug(slug) {
            "/".to_string()
        } else {
            slug_to_url(slug)
        };
        let preview_label = if is_sidebar_slug(slug) {
            "トップページで表示を確認"
        } else {
            "現在のページを見る"
        };
        body.push_str(&format!(
            "<input type='hidden' name='slug' value='{}'>\n\
             <p>対象ファイル: <code>{}</code> (<a href='{}'>{}</a>)</p>\n",
            escape_html(slug),
            escape_html(&format!("{slug}.md")),
            escape_html(&preview_url),
            preview_label
        ));
    }

    let attach_panel = render_editor_attachment_panel(state, session, "markdown");
    body.push_str(&format!(
        "<p><label for='markdown'>本文 (Markdown):</label></p>\n\
         {attach_panel}\
         <p><textarea id='markdown' name='markdown' class='editor'>{}</textarea><br>\n\
         <small>差し込みタグ: <code>{{{{recent}}}}</code> / <code>{{{{recent:10}}}}</code>（最近の更新）、\
         <code>{{{{pagelist}}}}</code>（ページ一覧）、<code>{{{{calendar}}}}</code>（月間カレンダー）、\
         <code>{{{{tags}}}}</code>（タグ一覧）、<code>{{{{search}}}}</code>（検索窓）、\
         <code>{{{{moecounter}}}}</code> / <code>{{{{moecounter:名前:rule34}}}}</code>（カウンター）、\
         <code>{{{{youtube:URLまたはID}}}}</code> / <code>{{{{nicovideo:URLまたはID}}}}</code>（動画埋め込み）<br>\
         記事にタグを付けたい場合は <code>&lt;!-- tags: rust, web --&gt;</code> の行を入れます。</small></p>\n\
         <p><input type='submit' value='保存する'></p>\n\
         </form>\n",
        escape_html(markdown)
    ));

    // 既存ページ（かつ大切な `index`, `menu`, `right` 以外）なら削除フォームを下部に配置する。
    if !is_new && !is_protected_slug(slug) {
        body.push_str(&format!(
            "<hr>\n<form class='cms-form' method='post' action='/_admin/delete' onsubmit=\"return confirm('本当にこのページを削除しますか？');\">\n\
             <input type='hidden' name='csrf_token' value='{}'>\n\
             <input type='hidden' name='slug' value='{}'>\n\
             <p><input type='submit' value='このページを削除する'></p>\n\
             </form>\n",
            escape_html(&session.csrf_token),
            escape_html(slug)
        ));
    }

    body.push_str("</div>\n");

    let status = if error_msg.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };

    render_layout(
        state,
        LayoutPage {
            page_title: &heading,
            content_html: &body,
            show_breadcrumbs: true,
            status,
            session: Some(session),
            edit_slug: None,
        },
    )
}

/// `GET /_admin/new` — 新規ページ作成フォーム。
pub async fn show_new_page(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(query): Query<NewPageQuery>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };
    let initial_slug = query
        .slug
        .as_deref()
        .and_then(normalize_writable_slug)
        .unwrap_or_default();
    let template_md = if initial_slug.is_empty() {
        "# タイトル\n\n".to_string()
    } else {
        format!("# {initial_slug}\n\n")
    };
    render_editor_page(&state, &session, &initial_slug, &template_md, true, None)
}

/// `GET /_admin/edit` — トップページ (`index`) の編集フォーム。
pub async fn show_edit_index(State(state): State<Arc<AppState>>, cookies: Cookies) -> Response {
    show_edit_slug(state, cookies, "index".to_string()).await
}

/// `GET /_admin/edit/{*path}` — 指定ページの編集フォーム。
pub async fn show_edit_page(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    AxumPath(raw_path): AxumPath<String>,
) -> Response {
    show_edit_slug(state, cookies, raw_path).await
}

async fn show_edit_slug(state: Arc<AppState>, cookies: Cookies, raw_path: String) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };
    let Some(slug) = normalize_writable_slug(&raw_path) else {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::BAD_REQUEST,
            "不正なページパス",
            "このページパスは編集できません。",
        );
    };
    let Some(md_path) = resolve_content_file(&state.content_dir, &slug) else {
        // まだ存在しない（例: `menu` や `right` が未作成）場合は、それぞれ既定の雛形を開けるようにする。
        let initial_md = match slug.as_str() {
            "menu" => DEFAULT_LEFT_MARKDOWN.to_string(),
            "right" => DEFAULT_RIGHT_MARKDOWN.to_string(),
            _ => format!("# {slug}\n\n"),
        };
        return render_editor_page(&state, &session, &slug, &initial_md, false, None);
    };
    let Ok(markdown) = fs::read_to_string(&md_path) else {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::INTERNAL_SERVER_ERROR,
            "読み込みエラー",
            "Markdown ファイルを読み込めませんでした。",
        );
    };
    render_editor_page(&state, &session, &slug, &markdown, false, None)
}

/// `POST /_admin/save` — Markdown ページをアトミックに保存する（Kukiki の `[...]` バグの無い素直な保存）。
pub async fn post_save_page(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<SavePageForm>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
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

    let is_new = form.is_new.as_deref() == Some("1");
    let Some(slug) = normalize_writable_slug(&form.slug) else {
        return render_editor_page(
            &state,
            &session,
            &form.slug,
            &form.markdown,
            is_new,
            Some("ページパスに使えない文字または予約名が含まれています。"),
        );
    };

    // 既存ファイルのパス（`dev/index.md` 等）があればそこへ上書きし、無ければ `{slug}.md` へ保存。
    let target_path = resolve_content_file(&state.content_dir, &slug)
        .unwrap_or_else(|| state.content_dir.join(format!("{slug}.md")));

    if is_new && target_path.exists() {
        return render_editor_page(
            &state,
            &session,
            &slug,
            &form.markdown,
            true,
            Some("同じ名前のページがすでに存在します。既存の編集画面から更新してください。"),
        );
    }

    // ブラウザの `<textarea>` が送る `\r\n` を `\n` に統一し、末尾に改行が 1 つある綺麗な Markdown に整える。
    let normalized_md = normalize_markdown_newlines(&form.markdown);

    if let Err(err) = write_atomic(&target_path, normalized_md.as_bytes()) {
        return render_editor_page(
            &state,
            &session,
            &slug,
            &form.markdown,
            is_new,
            Some(&format!("保存に失敗しました: {err}")),
        );
    }

    // `menu` / `right` はサイドバー用なので保存後はトップへ戻る。通常ページは保存先 URL へリダイレクト。
    let dest = if is_sidebar_slug(&slug) {
        "/".to_string()
    } else {
        slug_to_url(&slug)
    };
    Redirect::to(&dest).into_response()
}

/// `POST /_admin/delete` — 指定ページを削除する（`index`, `menu`, `right` は誤削除防止のため保護）。
pub async fn post_delete_page(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<DeletePageForm>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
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

    let Some(slug) = normalize_writable_slug(&form.slug) else {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::BAD_REQUEST,
            "不正なリクエスト",
            "指定されたページパスが無効です。",
        );
    };

    if is_protected_slug(&slug) {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::BAD_REQUEST,
            "削除不可",
            "トップページ・左ペイン・右ペインは誤削除防止のため削除できません。",
        );
    }

    let Some(target) = resolve_content_file(&state.content_dir, &slug) else {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::NOT_FOUND,
            "見つかりません",
            "削除対象のページが存在しません。",
        );
    };

    if let Err(err) = fs::remove_file(&target) {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::INTERNAL_SERVER_ERROR,
            "削除失敗",
            &format!("ファイルを削除できませんでした: {err}"),
        );
    }

    // 空になったサブディレクトリは掃除しておく（`content_dir` 自体は絶対に消さない）。
    cleanup_empty_parents(target.parent(), &state.content_dir);
    Redirect::to("/pagelist.html").into_response()
}

fn cleanup_empty_parents(mut dir: Option<&Path>, root: &Path) {
    while let Some(current) = dir {
        if current == root || !current.starts_with(root) {
            break;
        }
        if fs::remove_dir(current).is_err() {
            break;
        }
        dir = current.parent();
    }
}

struct DiaryFormView<'a> {
    status: StatusCode,
    date: &'a str,
    slug_part: &'a str,
    existing_stem: Option<&'a str>,
    title: &'a str,
    tags: &'a str,
    body_text: &'a str,
    error_msg: Option<&'a str>,
}

fn is_safe_diary_stem(stem: &str) -> bool {
    extract_diary_date_from_stem(stem).is_some()
        && !stem.contains(['/', '\\', '.'])
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn resolve_next_diary_stem(diary_dir: &Path, date: &str) -> String {
    if !diary_dir.join(format!("{date}.md")).exists() {
        return date.to_string();
    }
    for n in 2..=999 {
        let candidate = format!("{date}-{n}");
        if !diary_dir.join(format!("{candidate}.md")).exists() {
            return candidate;
        }
    }
    format!("{date}-{}", Local::now().format("%H%M%S"))
}

/// `GET /_admin/diary` — 技術ブログ／日記の投稿・編集フォーム。
///
/// - `?entry=YYYY-MM-DD-slug` が指定されていれば既存記事を編集モードで開く。
/// - 指定が無ければ新規投稿モードとして開き、タグ初期値に `diary` を入れる。
pub async fn show_diary_form(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(query): Query<DiaryQuery>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };

    if let Some(entry_stem) = query
        .entry
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_diary_stem(s))
    {
        let target = state.content_dir.join("diary").join(format!("{entry_stem}.md"));
        if let Ok(md) = fs::read_to_string(&target) {
            let date = extract_diary_date_from_stem(entry_stem)
                .unwrap_or_else(|| Local::now().format("%Y-%m-%d").to_string());
            let slug_part = extract_diary_slug_suffix(entry_stem);
            let (title, tags, body_text) = split_diary_meta_and_body(&md, &date);
            return render_diary_html(
                &state,
                &session,
                &DiaryFormView {
                    status: StatusCode::OK,
                    date: &date,
                    slug_part: &slug_part,
                    existing_stem: Some(entry_stem),
                    title: &title,
                    tags: &tags,
                    body_text: &body_text,
                    error_msg: None,
                },
            );
        }
    }

    let date = query
        .date
        .as_deref()
        .filter(|d| is_valid_diary_date(d))
        .map(ToString::to_string)
        .unwrap_or_else(|| Local::now().format("%Y-%m-%d").to_string());

    render_diary_html(
        &state,
        &session,
        &DiaryFormView {
            status: StatusCode::OK,
            date: &date,
            slug_part: "",
            existing_stem: None,
            title: "",
            tags: "diary",
            body_text: "",
            error_msg: None,
        },
    )
}

/// `POST /_admin/diary` — 技術ブログ／日記エントリを `content/diary/*.md` へアトミック保存する。
pub async fn post_save_diary(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<DiarySaveForm>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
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

    let date = form.date.trim();
    let slug_raw = form.slug.as_deref().unwrap_or("").trim();
    let tags_raw = form.tags.as_deref().unwrap_or("");
    let existing_stem = form
        .existing_stem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(old) = existing_stem
        && !is_safe_diary_stem(old)
    {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::BAD_REQUEST,
            "不正な記事指定",
            "編集対象の日記スラッグが無効です。",
        );
    }

    if !is_valid_diary_date(date) {
        return render_diary_html(
            &state,
            &session,
            &DiaryFormView {
                status: StatusCode::BAD_REQUEST,
                date,
                slug_part: slug_raw,
                existing_stem,
                title: &form.title,
                tags: tags_raw,
                body_text: &form.body,
                error_msg: Some("日付は YYYY-MM-DD 形式で入力してください。"),
            },
        );
    }

    let diary_dir = state.content_dir.join("diary");
    let target_stem = match parse_diary_slug_part(slug_raw) {
        DiarySlugPart::Invalid => {
            return render_diary_html(
                &state,
                &session,
                &DiaryFormView {
                    status: StatusCode::BAD_REQUEST,
                    date,
                    slug_part: slug_raw,
                    existing_stem,
                    title: &form.title,
                    tags: tags_raw,
                    body_text: &form.body,
                    error_msg: Some("スラッグは半角英数字とハイフン・アンダースコアのみ（64文字以内）で入力してください。"),
                },
            );
        }
        DiarySlugPart::Valid(part) => format!("{date}-{part}"),
        DiarySlugPart::Empty => match existing_stem {
            Some(old) if extract_diary_date_from_stem(old).as_deref() == Some(date) => {
                // 編集時かつ日付変更なしなら、意図せず上書きしない限り元のステム（または日付単体）を使う。
                if extract_diary_slug_suffix(old).is_empty() {
                    old.to_string()
                } else {
                    date.to_string()
                }
            }
            _ => resolve_next_diary_stem(&diary_dir, date),
        },
    };

    let target = diary_dir.join(format!("{target_stem}.md"));
    if existing_stem != Some(target_stem.as_str()) && target.exists() {
        return render_diary_html(
            &state,
            &session,
            &DiaryFormView {
                status: StatusCode::BAD_REQUEST,
                date,
                slug_part: slug_raw,
                existing_stem,
                title: &form.title,
                tags: tags_raw,
                body_text: &form.body,
                error_msg: Some("同じ日付・スラッグの記事がすでに存在します。別のスラッグを入力してください。"),
            },
        );
    }

    let clean_title = form.title.trim();
    let heading = if clean_title.is_empty() {
        date.to_string()
    } else {
        clean_title.to_string()
    };
    let parsed_tags = parse_tags(tags_raw);
    let tag_comment = format_tags_comment(&parsed_tags);
    let clean_body = form.body.replace("\r\n", "\n");
    let raw_doc = if tag_comment.is_empty() {
        format!("# {heading}\n\n{clean_body}")
    } else {
        format!("# {heading}\n{tag_comment}\n\n{clean_body}")
    };
    let markdown = normalize_markdown_newlines(&raw_doc);

    if let Err(err) = write_atomic(&target, markdown.as_bytes()) {
        return render_diary_html(
            &state,
            &session,
            &DiaryFormView {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                date,
                slug_part: slug_raw,
                existing_stem,
                title: &form.title,
                tags: tags_raw,
                body_text: &form.body,
                error_msg: Some(&format!("保存に失敗しました: {err}")),
            },
        );
    }

    // 日付やスラッグを変えて別ファイル名へ保存した場合は旧ファイルを掃除する。
    if let Some(old) = existing_stem
        && old != target_stem
    {
        let _ = fs::remove_file(diary_dir.join(format!("{old}.md")));
    }

    Redirect::to(&format!("/diary/{target_stem}.html")).into_response()
}

fn render_diary_html(
    state: &AppState,
    session: &AdminSession,
    view: &DiaryFormView<'_>,
) -> Response {
    let heading = if view.existing_stem.is_some() {
        "記事を編集する"
    } else {
        "技術メモ・日記を書く"
    };
    let mut html = format!("<div class='entry'>\n<h2>{heading}</h2>\n");
    if let Some(err) = view.error_msg {
        html.push_str(&format!(
            "<div class='notice error'>{}</div>\n",
            escape_html(err)
        ));
    }

    let existing_hidden = view
        .existing_stem
        .map(|s| {
            format!(
                "<input type='hidden' name='existing_stem' value='{}'>\n",
                escape_html(s)
            )
        })
        .unwrap_or_default();

    let attach_panel = render_editor_attachment_panel(state, session, "body");
    html.push_str(&format!(
        "<form class='cms-form' method='post' action='/_admin/diary'>\n\
         <input type='hidden' name='csrf_token' value='{}'>\n\
         {existing_hidden}\
         <p><label for='date'>日付 (YYYY-MM-DD):</label><br>\n\
         <input id='date' name='date' type='date' value='{}' required></p>\n\
         <p><label for='slug'>記事識別スラッグ (任意・同日複数投稿用):</label><br>\n\
         <input id='slug' name='slug' type='text' size='32' value='{}' placeholder='例: axum-memo (空欄なら日付のみ／自動連番)'></p>\n\
         <p><label for='title'>タイトル:</label><br>\n\
         <input id='title' name='title' type='text' size='48' value='{}' placeholder='例: Axum で検索を作った話'></p>\n\
         <p><label for='tags'>タグ (カンマ区切り):</label><br>\n\
         <input id='tags' name='tags' type='text' size='48' value='{}' placeholder='例: diary, rust, axum'></p>\n\
         <p><label for='body'>本文 (Markdown):</label></p>\n\
         {attach_panel}\
         <p><textarea id='body' name='body' class='editor'>{}</textarea></p>\n\
         <p><input type='submit' value='保存する'></p>\n\
         </form>\n",
        escape_html(&session.csrf_token),
        escape_html(view.date),
        escape_html(view.slug_part),
        escape_html(view.title),
        escape_html(view.tags),
        escape_html(view.body_text),
    ));

    if let Some(stem) = view.existing_stem {
        html.push_str(&format!(
            "<p><a href='/diary/{}.html'>記事を見る</a> | <a href='/_admin/edit/diary/{}'>Markdown 直接編集・削除</a> | <a href='/diary/'>記事一覧</a></p>\n</div>\n",
            escape_html(stem),
            escape_html(stem)
        ));
    } else {
        html.push_str("<p><a href='/diary/'>記事一覧を見る</a></p>\n</div>\n");
    }

    render_layout(
        state,
        LayoutPage {
            page_title: heading,
            content_html: &html,
            show_breadcrumbs: true,
            status: view.status,
            session: Some(session),
            edit_slug: None,
        },
    )
}

/// `YYYY-MM-DD` 形式の妥当な日付文字列かどうかを確認する。
pub fn is_valid_diary_date(s: &str) -> bool {
    chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").is_ok()
}

fn normalize_markdown_newlines(raw: &str) -> String {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed_end = lf.trim_end_matches('\n');
    if trimmed_end.is_empty() {
        String::new()
    } else {
        format!("{trimmed_end}\n")
    }
}
