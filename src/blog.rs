//! 技術ブログ向け機能モジュール（タグ・サイト内全文検索・月間テーブルカレンダー・複数日記支援）。

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Datelike, Local, Months, NaiveDate, TimeZone, Utc};
use serde::Deserialize;
use tower_cookies::Cookies;

use crate::{
    AppState,
    auth::current_session,
    content::{PageSummary, collect_pages, is_valid_diary_date},
    render::{
        LayoutPage, escape_html, extract_title, fence_marker, render_layout_for_month,
    },
};

#[derive(Deserialize)]
pub struct CalendarQuery {
    pub cal: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagMode {
    And,
    Or,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SearchScope {
    #[default]
    Regular,
    Twitter,
}

/// `/search` の複数タグ (`?tag=A&tag=B`) や日付範囲 (`since`/`until`)・検索対象 (`scope`) を保持するクエリ構造体。
#[derive(Debug, PartialEq, Eq)]
pub struct SearchParams {
    pub scope: SearchScope,
    pub q: String,
    pub tags: Vec<String>,
    pub tag_mode: TagMode,
    pub since: String,
    pub until: String,
    pub cal: Option<String>,
}

/// Twitter 日記の個別記事ページ (`twitter/YYYY-MM-DD`) か判定する。
pub fn is_twitter_diary_page(page: &PageSummary) -> bool {
    page.slug.starts_with("twitter/") && page.slug != "twitter/index"
}

/// 検索式の構文木 (AST)。C++ の再帰下降パーサと同じ発想で組み立てる。
#[derive(Debug, PartialEq, Eq)]
pub enum QueryExpr {
    And(Box<QueryExpr>, Box<QueryExpr>),
    Or(Box<QueryExpr>, Box<QueryExpr>),
    Not(Box<QueryExpr>),
    Pred(QueryPred),
}

/// 検索式の葉ノード（個々の条件）。
#[derive(Debug, PartialEq, Eq)]
pub enum QueryPred {
    /// タイトル・本文・タグ・スラッグのどこかに含まれる語句
    Text(String),
    /// `title:語句`
    Title(String),
    /// `tag:タグ名`（大文字・小文字無視の完全一致）
    Tag(String),
    /// `since:YYYY-MM-DD`
    Since(String),
    /// `until:YYYY-MM-DD`
    Until(String),
    /// 不正な演算子引数などで常に偽になるノード
    AlwaysFalse,
}

pub struct ParsedQuery {
    pub expr: Option<QueryExpr>,
    pub warnings: Vec<String>,
}

/// 日記スラッグ補足入力（同日複数投稿用）の検証結果。
pub enum DiarySlugPart {
    Empty,
    Valid(String),
    Invalid,
}

/// UTF-8 文字列をクエリパラメータ用に URL エンコードする（`%XX` / スペースは `+`）。
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// URL クエリの `%XX` と `+` を UTF-8 文字列へデコードする。
pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// カンマ（`,`）または読点（`、`）区切りのタグ入力を整形・重複除去して返す。
pub fn parse_tags(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for part in raw.split([',', '、']) {
        let tag = part.trim();
        if tag.is_empty() {
            continue;
        }
        let key = tag.to_lowercase();
        if seen.insert(key) {
            out.push(tag.to_string());
        }
    }
    out
}

/// Markdown 中の `<!-- tags: ... -->` コメント行（コードブロック外）からタグ一覧を抽出する。
pub fn extract_tags_from_markdown(markdown: &str) -> Vec<String> {
    let mut collected = Vec::new();
    let mut seen = HashSet::new();
    let mut in_fence: Option<char> = None;

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(marker) = fence_marker(trimmed) {
            in_fence = match in_fence {
                Some(open) if open == marker => None,
                Some(open) => Some(open),
                None => Some(marker),
            };
            continue;
        }
        if in_fence.is_some() {
            continue;
        }
        if let Some(rest) = parse_tag_comment_line(trimmed) {
            for tag in parse_tags(rest) {
                if seen.insert(tag.to_lowercase()) {
                    collected.push(tag);
                }
            }
        }
    }
    collected
}

fn parse_tag_comment_line(trimmed: &str) -> Option<&str> {
    let inner = trimmed.strip_prefix("<!--")?.strip_suffix("-->")?.trim();
    // `get(..5)` を使うことで UTF-8 マルチバイト文字の途中スライスによるパニックを防ぐ。
    if inner.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("tags:")) {
        Some(inner[5..].trim())
    } else {
        None
    }
}

/// タグ配列を Markdown 保存用の `<!-- tags: ... -->` 行へ整形する。
pub fn format_tags_comment(tags: &[String]) -> String {
    if tags.is_empty() {
        String::new()
    } else {
        format!("<!-- tags: {} -->", tags.join(", "))
    }
}

/// 日記記事編集フォーム用に `(タイトル, カンマ区切りタグ, タグ行と先頭H1を除いた本文)` へ分解する。
pub fn split_diary_meta_and_body(markdown: &str, fallback_date: &str) -> (String, String, String) {
    let normalized = markdown.replace("\r\n", "\n");
    let title = extract_title(&normalized).unwrap_or_else(|| format!("{fallback_date} の日記"));
    let tags = extract_tags_from_markdown(&normalized).join(", ");
    let body = strip_leading_h1_and_tag_comments(&normalized);
    (title, tags, body)
}

/// 一覧カード (`div.entry`) 描画や検索抜粋向けに、先頭の `# タイトル` と `<!-- tags: ... -->` 行を取り除く。
pub fn strip_leading_h1_and_tag_comments(markdown: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut skipped_h1 = false;
    let mut in_fence: Option<char> = None;

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(marker) = fence_marker(trimmed) {
            in_fence = match in_fence {
                Some(open) if open == marker => None,
                Some(open) => Some(open),
                None => Some(marker),
            };
            lines.push(line);
            continue;
        }
        if in_fence.is_none() {
            if !skipped_h1 && trimmed.is_empty() {
                continue;
            }
            if !skipped_h1 {
                skipped_h1 = true;
                if trimmed.starts_with("# ") {
                    continue;
                }
            }
            if parse_tag_comment_line(trimmed).is_some() {
                continue;
            }
        }
        lines.push(line);
    }

    lines.join("\n").trim_start_matches('\n').to_string()
}

/// `YYYY-MM-DD` または `YYYY-MM-DD-slug` 形式の日記ステムから日付部分 (`YYYY-MM-DD`) を取り出す。
pub fn extract_diary_date_from_stem(stem: &str) -> Option<String> {
    let date_part = stem.get(..10)?;
    if !is_valid_diary_date(date_part) {
        return None;
    }
    if stem.len() == 10 || (stem.len() > 11 && stem.as_bytes().get(10) == Some(&b'-')) {
        Some(date_part.to_string())
    } else {
        None
    }
}

/// `YYYY-MM-DD-slug` から後半の `slug` 部分だけを取り出す（無ければ空文字列）。
pub fn extract_diary_slug_suffix(stem: &str) -> String {
    if stem.len() > 11 && stem.as_bytes().get(10) == Some(&b'-') {
        stem[11..].to_string()
    } else {
        String::new()
    }
}

/// 同日複数記事用の任意スラッグ部分（半角英数字・`-`・`_` のみ）を検査する。
pub fn parse_diary_slug_part(raw: &str) -> DiarySlugPart {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DiarySlugPart::Empty;
    }
    if trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        DiarySlugPart::Valid(trimmed.to_string())
    } else {
        DiarySlugPart::Invalid
    }
}

/// `?cal=YYYY-MM` や `{{calendar:YYYY-MM}}` の年月文字列をパースする。
pub fn parse_year_month(raw: Option<&str>) -> Option<(i32, u32)> {
    let s = raw?.trim();
    let (y_str, m_str) = s.split_once('-')?;
    let year: i32 = y_str.parse().ok()?;
    let month: u32 = m_str.parse().ok()?;
    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    NaiveDate::from_ymd_opt(year, month, 1)?;
    Some((year, month))
}

/// サイト全体のタグ一覧と記事数を集計し、件数降順・名前昇順で返す。
pub fn collect_tag_counts(pages: &[PageSummary]) -> Vec<(String, usize)> {
    // 大文字・小文字違いを同じタグとして数え、最初に見つけた表記を表示名に使う。
    let mut map: HashMap<String, (String, usize)> = HashMap::new();
    for page in pages {
        for tag in &page.tags {
            let key = tag.to_lowercase();
            map.entry(key)
                .and_modify(|(_, cnt)| *cnt += 1)
                .or_insert_with(|| (tag.clone(), 1));
        }
    }
    let mut list: Vec<(String, usize)> = map.into_values().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase())));
    list
}

/// 記事ヘッダ・検索結果で使うクリック可能なタグチップ群 (`<span class="tags">...`) を生成する。
pub fn render_tag_links_inline_for(tags: &[String], scope: SearchScope) -> String {
    if tags.is_empty() {
        return String::new();
    }
    let prefix = match scope {
        SearchScope::Regular => "/search?tag=",
        SearchScope::Twitter => "/search?scope=twitter&tag=",
    };
    let mut html = String::from("<span class=\"tags\">");
    for tag in tags {
        html.push_str(&format!(
            "<a class=\"tag-chip\" href=\"{prefix}{}\">{}</a> ",
            url_encode(tag),
            escape_html(tag)
        ));
    }
    html.push_str("</span>");
    html
}

/// 記事上部などに差し込む「投稿日・タグ・（管理者なら）編集リンク」のメタ情報バーを生成する。
pub fn render_page_meta_bar_for(
    diary_date: Option<&str>,
    tags: &[String],
    diary_entry_stem: Option<&str>,
    is_twitter: bool,
) -> String {
    if diary_date.is_none() && tags.is_empty() && diary_entry_stem.is_none() {
        return String::new();
    }
    let date_base = if is_twitter {
        "/twitter/?date="
    } else {
        "/diary/?date="
    };
    let scope = if is_twitter {
        SearchScope::Twitter
    } else {
        SearchScope::Regular
    };
    let mut parts = Vec::new();
    if let Some(date) = diary_date {
        parts.push(format!(
            "投稿日: <a href=\"{date_base}{}\">{}</a>",
            escape_html(date),
            escape_html(date)
        ));
    }
    if !tags.is_empty() {
        parts.push(format!(
            "タグ: {}",
            render_tag_links_inline_for(tags, scope)
        ));
    }
    if let Some(stem) = diary_entry_stem {
        parts.push(format!(
            "<a href=\"/_admin/diary?entry={}\">ブログ形式で編集</a>",
            url_encode(stem)
        ));
    }
    format!("<div class=\"entry-meta\">{}</div>\n", parts.join(" | "))
}

/// `{{search}}` ウィジェット用のコンパクトなサイト内検索フォームを描画する（Twitter 日記は別枠）。
pub fn render_search_box_html() -> String {
    String::from(
        "<form class=\"search-box\" method=\"get\" action=\"/search\">\n\
         <input type=\"text\" name=\"q\" placeholder=\"検索 / tag:rust\" aria-label=\"サイト内検索\">\n\
         <button type=\"submit\">検索</button>\n\
         </form>\n",
    )
}

/// `{{twitter_search}}` ウィジェット用の Twitter 日記専用検索フォームを描画する。
pub fn render_twitter_search_box_html() -> String {
    String::from(
        "<form class=\"search-box\" method=\"get\" action=\"/search\">\n\
         <input type=\"hidden\" name=\"scope\" value=\"twitter\">\n\
         <input type=\"text\" name=\"q\" placeholder=\"Twitter日記検索 / tag:...\" aria-label=\"Twitter日記検索\">\n\
         <button type=\"submit\">検索</button>\n\
         </form>\n",
    )
}

/// `{{tags}}` ウィジェット用のタグ一覧 HTML を生成する（Twitter 日記のタグは除外して別枠管理）。
pub fn render_tags_html(pages: &[PageSummary]) -> String {
    let regular: Vec<PageSummary> = pages
        .iter()
        .filter(|p| !p.slug.starts_with("twitter/"))
        .cloned()
        .collect();
    render_tags_html_for(&regular, SearchScope::Regular)
}

/// `{{twitter_tags}}` ウィジェット・`/twitter/` 用の Twitter 日記タグ一覧 HTML を生成する。
pub fn render_twitter_tags_html(pages: &[PageSummary]) -> String {
    let twitter: Vec<PageSummary> = pages
        .iter()
        .filter(|p| is_twitter_diary_page(p))
        .cloned()
        .collect();
    render_tags_html_for(&twitter, SearchScope::Twitter)
}

fn render_tags_html_for(pages: &[PageSummary], scope: SearchScope) -> String {
    let counts = collect_tag_counts(pages);
    if counts.is_empty() {
        return String::from("<div class=\"tag-list\"><small>タグはまだありません。</small></div>\n");
    }
    let prefix = match scope {
        SearchScope::Regular => "/search?tag=",
        SearchScope::Twitter => "/search?scope=twitter&tag=",
    };
    let render_chip = |tag: &str, count: usize| {
        format!(
            "<a class=\"tag-chip\" href=\"{prefix}{}\">{} ({})</a>\n",
            url_encode(tag),
            escape_html(tag),
            count
        )
    };

    let (frequent, single): (Vec<_>, Vec<_>) = counts.into_iter().partition(|(_, c)| *c >= 2);
    if frequent.is_empty() {
        let mut html = String::from("<div class=\"tag-list\">\n");
        for (tag, count) in single {
            html.push_str(&render_chip(&tag, count));
        }
        html.push_str("</div>\n");
        return html;
    }

    let mut html = String::from("<div class=\"tag-list\">\n");
    for (tag, count) in frequent {
        html.push_str(&render_chip(&tag, count));
    }
    html.push_str("</div>\n");
    if !single.is_empty() {
        html.push_str(&format!(
            "<details class=\"single-tags-details\">\n<summary>1件だけのタグ（{}個）</summary>\n<div class=\"tag-list\">\n",
            single.len()
        ));
        for (tag, count) in single {
            html.push_str(&render_chip(&tag, count));
        }
        html.push_str("</div>\n</details>\n");
    }
    html
}

#[derive(Clone, Copy)]
enum CalendarKind {
    Diary,
    Twitter,
}

/// `{{calendar}}` ウィジェット用の 2000 年代風 `<table>` 月間カレンダー HTML を生成する。
///
/// 投稿がある日だけ太字リンク (`/diary/?date=YYYY-MM-DD`) になり、`«` / `»` で `?cal=YYYY-MM` を切り替える。
pub fn render_calendar_html(pages: &[PageSummary], target_ym: Option<(i32, u32)>) -> String {
    render_calendar_html_for(pages, target_ym, CalendarKind::Diary)
}

/// `{{twitter_calendar}}` ウィジェット用の Twitter 日記向け月間カレンダー HTML を生成する。
///
/// Twitter 日記がある日だけ太字リンク (`/twitter/?date=YYYY-MM-DD`) になり、`«` / `»` で `?cal=YYYY-MM` を切り替える。
pub fn render_twitter_calendar_html(
    pages: &[PageSummary],
    target_ym: Option<(i32, u32)>,
) -> String {
    render_calendar_html_for(pages, target_ym, CalendarKind::Twitter)
}

fn render_calendar_html_for(
    pages: &[PageSummary],
    target_ym: Option<(i32, u32)>,
    kind: CalendarKind,
) -> String {
    let today = Local::now().date_naive();
    let (year, month) = target_ym.unwrap_or((today.year(), today.month()));
    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
        return String::new();
    };
    let prev = first
        .checked_sub_months(Months::new(1))
        .unwrap_or(first);
    let next = first
        .checked_add_months(Months::new(1))
        .unwrap_or(first);
    let days_in_month = next.signed_duration_since(first).num_days().max(28) as u32;

    // 対象年月に投稿が存在する日番号 (`1..=31`) を HashSet に集める。
    let prefix = format!("{year:04}-{month:02}-");
    let mut post_days: HashSet<u32> = HashSet::new();
    for page in pages {
        let date_opt = match kind {
            CalendarKind::Diary => page.diary_date.as_deref(),
            CalendarKind::Twitter => page.twitter_date.as_deref(),
        };
        if let Some(d) = date_opt
            && let Some(day_str) = d.strip_prefix(&prefix)
            && let Ok(day) = day_str.parse::<u32>()
        {
            post_days.insert(day);
        }
    }

    let mut html = format!(
        "<div class=\"calendar-widget\">\n\
         <div class=\"calendar-nav\">\n\
         <a href=\"?cal={:04}-{:02}\" title=\"前の月\">&laquo;</a>\n\
         <span>{}年{}月</span>\n\
         <a href=\"?cal={:04}-{:02}\" title=\"次の月\">&raquo;</a>\n\
         </div>\n\
         <table class=\"calendar\">\n\
         <thead><tr><th class=\"sun\">日</th><th>月</th><th>火</th><th>水</th><th>木</th><th>金</th><th class=\"sat\">土</th></tr></thead>\n\
         <tbody>\n",
        prev.year(),
        prev.month(),
        year,
        month,
        next.year(),
        next.month()
    );

    let start_offset = first.weekday().num_days_from_sunday();
    let total_cells = (start_offset + days_in_month).div_ceil(7) * 7;

    for cell in 0..total_cells {
        let col = cell % 7;
        if col == 0 {
            html.push_str("<tr>");
        }

        if cell < start_offset || cell >= start_offset + days_in_month {
            html.push_str("<td></td>");
        } else {
            let day = cell - start_offset + 1;
            let is_today = today.year() == year && today.month() == month && today.day() == day;
            let has_post = post_days.contains(&day);

            let mut classes = Vec::new();
            if col == 0 {
                classes.push("sun");
            } else if col == 6 {
                classes.push("sat");
            }
            if has_post {
                classes.push("has-post");
            }
            if is_today {
                classes.push("today");
            }
            let class_attr = if classes.is_empty() {
                String::new()
            } else {
                format!(" class=\"{}\"", classes.join(" "))
            };

            let date_base = match kind {
                CalendarKind::Diary => "/diary/?date=",
                CalendarKind::Twitter => "/twitter/?date=",
            };
            if has_post {
                html.push_str(&format!(
                    "<td{class_attr}><a href=\"{date_base}{year:04}-{month:02}-{day:02}\">{day}</a></td>"
                ));
            } else {
                html.push_str(&format!("<td{class_attr}>{day}</td>"));
            }
        }

        if col == 6 {
            html.push_str("</tr>\n");
        }
    }

    html.push_str("</tbody>\n</table>\n</div>\n");
    html
}

/// URL クエリ文字列 (`?q=...&tag=A&tag=B&tag_mode=or&since=...&until=...`) を安全に分解する。
///
/// Axum 標準の `Query<T>` (`serde_urlencoded`) は `?tag=A&tag=B` の重複キーを `Vec<String>` に
/// 変換できないため、`RawQuery` から直接パースして複数タグチェックボックスを扱えるようにする。
pub fn parse_search_params(raw_query: Option<&str>) -> SearchParams {
    let mut params = SearchParams {
        scope: SearchScope::Regular,
        q: String::new(),
        tags: Vec::new(),
        tag_mode: TagMode::And,
        since: String::new(),
        until: String::new(),
        cal: None,
    };
    let mut seen_tags = HashSet::new();

    let Some(raw) = raw_query else {
        return params;
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(raw_k);
        let val = url_decode(raw_v);
        match key.as_str() {
            "scope" => {
                if val.eq_ignore_ascii_case("twitter") {
                    params.scope = SearchScope::Twitter;
                } else {
                    params.scope = SearchScope::Regular;
                }
            }
            "q" => params.q = val.trim().to_string(),
            "tag" => {
                let tag = val.trim();
                if !tag.is_empty() && seen_tags.insert(tag.to_lowercase()) {
                    params.tags.push(tag.to_string());
                }
            }
            "tag_mode" => {
                if val.eq_ignore_ascii_case("or") {
                    params.tag_mode = TagMode::Or;
                } else {
                    params.tag_mode = TagMode::And;
                }
            }
            "since" => params.since = val.trim().to_string(),
            "until" => params.until = val.trim().to_string(),
            "cal" => {
                let c = val.trim();
                if !c.is_empty() {
                    params.cal = Some(c.to_string());
                }
            }
            _ => {}
        }
    }
    params
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Word(String),
}

fn tokenize_query(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '(' {
            chars.next();
            tokens.push(Token::LParen);
            continue;
        }
        if ch == ')' {
            chars.next();
            tokens.push(Token::RParen);
            continue;
        }
        if ch == '-' {
            chars.next();
            if chars.peek().is_some_and(|c| !c.is_whitespace() && *c != ')') {
                tokens.push(Token::Not);
            } else {
                tokens.push(Token::Word("-".to_string()));
            }
            continue;
        }

        let mut buf = String::new();
        let mut had_quotes = false;
        while let Some(&c) = chars.peek() {
            if c == '"' {
                had_quotes = true;
                chars.next();
                for qch in chars.by_ref() {
                    if qch == '"' {
                        break;
                    }
                    buf.push(qch);
                }
            } else if c.is_whitespace() || c == '(' || c == ')' {
                break;
            } else {
                buf.push(c);
                chars.next();
            }
        }

        if buf.is_empty() && !had_quotes {
            continue;
        }
        if !had_quotes {
            match buf.as_str() {
                "AND" => {
                    tokens.push(Token::And);
                    continue;
                }
                "OR" => {
                    tokens.push(Token::Or);
                    continue;
                }
                "NOT" => {
                    tokens.push(Token::Not);
                    continue;
                }
                _ => {}
            }
        }
        if !buf.is_empty() {
            tokens.push(Token::Word(buf));
        }
    }
    tokens
}

struct QueryParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    warnings: Vec<String>,
}

impl<'a> QueryParser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_or(&mut self) -> Option<QueryExpr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            if let Some(rhs) = self.parse_and() {
                lhs = QueryExpr::Or(Box::new(lhs), Box::new(rhs));
            } else {
                self.warnings
                    .push("OR の右側に検索条件がありません。".to_string());
                break;
            }
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<QueryExpr> {
        let mut lhs = self.parse_unary()?;
        loop {
            if matches!(self.peek(), Some(Token::And)) {
                self.next();
                if let Some(rhs) = self.parse_unary() {
                    lhs = QueryExpr::And(Box::new(lhs), Box::new(rhs));
                } else {
                    self.warnings
                        .push("AND の右側に検索条件がありません。".to_string());
                    break;
                }
            } else if matches!(
                self.peek(),
                Some(Token::Word(_) | Token::LParen | Token::Not)
            ) {
                // スペース区切りは暗黙の AND として結合する
                let rhs = self.parse_unary()?;
                lhs = QueryExpr::And(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<QueryExpr> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            if let Some(inner) = self.parse_unary() {
                return Some(QueryExpr::Not(Box::new(inner)));
            }
            self.warnings
                .push("NOT / - の後ろに検索条件がありません。".to_string());
            return None;
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<QueryExpr> {
        match self.peek() {
            Some(Token::LParen) => {
                self.next();
                let inner = self.parse_or();
                if matches!(self.peek(), Some(Token::RParen)) {
                    self.next();
                } else {
                    self.warnings
                        .push("閉じ括弧 ) が不足していたため補完しました。".to_string());
                }
                inner
            }
            Some(Token::Word(w)) => {
                let word = w.clone();
                self.next();
                Some(QueryExpr::Pred(word_to_pred(&word, &mut self.warnings)))
            }
            _ => None,
        }
    }
}

fn word_to_pred(word: &str, warnings: &mut Vec<String>) -> QueryPred {
    if word.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:")) {
        let tag = word[4..].trim();
        if tag.is_empty() {
            warnings.push("tag: の後ろにタグ名を指定してください。".to_string());
            return QueryPred::AlwaysFalse;
        }
        return QueryPred::Tag(tag.to_string());
    }
    if word.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("since:")) {
        let date = word[6..].trim();
        if is_valid_diary_date(date) {
            return QueryPred::Since(date.to_string());
        }
        warnings.push(format!("since:{date} は YYYY-MM-DD 形式で指定してください。"));
        return QueryPred::AlwaysFalse;
    }
    if word.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("until:")) {
        let date = word[6..].trim();
        if is_valid_diary_date(date) {
            return QueryPred::Until(date.to_string());
        }
        warnings.push(format!("until:{date} は YYYY-MM-DD 形式で指定してください。"));
        return QueryPred::AlwaysFalse;
    }
    if word.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("title:")) {
        let kw = word[6..].trim();
        if kw.is_empty() {
            warnings.push("title: の後ろに語句を指定してください。".to_string());
            return QueryPred::AlwaysFalse;
        }
        return QueryPred::Title(kw.to_lowercase());
    }
    QueryPred::Text(word.to_lowercase())
}

/// 検索クエリ文字列を構文木 (`QueryExpr`) にパースする（優先順位: `()`・`NOT`/`-` ＞ `AND` ＞ `OR`）。
pub fn parse_search_query(input: &str) -> ParsedQuery {
    let tokens = tokenize_query(input);
    let mut parser = QueryParser {
        tokens: &tokens,
        pos: 0,
        warnings: Vec::new(),
    };
    let mut expr = parser.parse_or();
    while let Some(tok) = parser.peek() {
        match tok {
            Token::RParen => {
                parser
                    .warnings
                    .push("対応する ( が無い閉じ括弧 ) を無視しました。".to_string());
                parser.pos += 1;
            }
            Token::And | Token::Or => {
                parser
                    .warnings
                    .push("演算子の位置が正しくないため一部を無視しました。".to_string());
                parser.pos += 1;
            }
            _ => {}
        }
        if let Some(more) = parser.parse_or() {
            expr = Some(match expr {
                Some(prev) => QueryExpr::And(Box::new(prev), Box::new(more)),
                None => more,
            });
        } else if parser.peek().is_none() {
            break;
        }
    }
    ParsedQuery {
        expr,
        warnings: parser.warnings,
    }
}

pub fn eval_query(expr: &QueryExpr, page: &PageSummary) -> bool {
    match expr {
        QueryExpr::And(a, b) => eval_query(a, page) && eval_query(b, page),
        QueryExpr::Or(a, b) => eval_query(a, page) || eval_query(b, page),
        QueryExpr::Not(inner) => !eval_query(inner, page),
        QueryExpr::Pred(pred) => eval_pred(pred, page),
    }
}

fn eval_pred(pred: &QueryPred, page: &PageSummary) -> bool {
    match pred {
        QueryPred::Text(term) => {
            page.title.to_lowercase().contains(term)
                || page.slug.to_lowercase().contains(term)
                || page.body_text.to_lowercase().contains(term)
                || page.tags.iter().any(|t| t.to_lowercase().contains(term))
        }
        QueryPred::Title(kw) => page.title.to_lowercase().contains(kw),
        QueryPred::Tag(tag) => page.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)),
        QueryPred::Since(date) => page
            .post_date()
            .is_some_and(|d| d >= date.as_str()),
        QueryPred::Until(date) => page
            .post_date()
            .is_some_and(|d| d <= date.as_str()),
        QueryPred::AlwaysFalse => false,
    }
}

fn collect_snippet_terms(expr: &QueryExpr, out: &mut Vec<String>) {
    match expr {
        QueryExpr::And(a, b) | QueryExpr::Or(a, b) => {
            collect_snippet_terms(a, out);
            collect_snippet_terms(b, out);
        }
        QueryExpr::Not(_) => {}
        QueryExpr::Pred(QueryPred::Text(t) | QueryPred::Title(t)) => {
            if !t.is_empty() {
                out.push(t.clone());
            }
        }
        QueryExpr::Pred(_) => {}
    }
}

fn render_search_page_form(params: &SearchParams, all_tags: &[(String, usize)]) -> String {
    let mut checks = String::new();
    if all_tags.is_empty() {
        checks.push_str("<small>（まだタグがありません）</small>");
    } else {
        let render_check = |tag: &str, count: usize, is_checked: bool| {
            let checked = if is_checked { " checked" } else { "" };
            format!(
                "<label class=\"tag-check\"><input type=\"checkbox\" name=\"tag\" value=\"{}\"{}> {} ({})</label>\n",
                escape_html(tag),
                checked,
                escape_html(tag),
                count
            )
        };
        let (shown, folded): (Vec<_>, Vec<_>) = all_tags.iter().partition(|(tag, count)| {
            *count >= 2 || params.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
        });
        if shown.is_empty() {
            for (tag, count) in folded {
                checks.push_str(&render_check(tag, *count, false));
            }
        } else {
            for (tag, count) in shown {
                let is_checked = params.tags.iter().any(|t| t.eq_ignore_ascii_case(tag));
                checks.push_str(&render_check(tag, *count, is_checked));
            }
            if !folded.is_empty() {
                checks.push_str(&format!(
                    "<details class=\"single-tags-details\">\n<summary>1件だけのタグ（{}個）</summary>\n",
                    folded.len()
                ));
                for (tag, count) in folded {
                    checks.push_str(&render_check(tag, *count, false));
                }
                checks.push_str("</details>\n");
            }
        }
    }

    let and_checked = if params.tag_mode == TagMode::And {
        " checked"
    } else {
        ""
    };
    let or_checked = if params.tag_mode == TagMode::Or {
        " checked"
    } else {
        ""
    };

    let scope_hidden = match params.scope {
        SearchScope::Regular => "",
        SearchScope::Twitter => "<input type=\"hidden\" name=\"scope\" value=\"twitter\">\n",
    };
    let clear_href = match params.scope {
        SearchScope::Regular => "/search",
        SearchScope::Twitter => "/search?scope=twitter",
    };
    let scope_switch = match params.scope {
        SearchScope::Regular => {
            "<p>検索対象: <strong>通常ページ・日記</strong> | <a href=\"/search?scope=twitter\">Twitter 日記</a></p>\n"
        }
        SearchScope::Twitter => {
            "<p>検索対象: <a href=\"/search\">通常ページ・日記</a> | <strong>Twitter 日記</strong></p>\n"
        }
    };

    format!(
        "{scope_switch}\
         <form class=\"cms-form search-page-form\" method=\"get\" action=\"/search\">\n\
         {scope_hidden}\
         <p><label for=\"search-q\">キーワード / 検索式:</label><br>\n\
         <input id=\"search-q\" type=\"text\" name=\"q\" size=\"46\" value=\"{}\" placeholder=\"例: Rust axum  または  (tag:Rust OR tag:diary) AND tag:web\"></p>\n\
         <p><label for=\"search-since\">期間:</label>\n\
         <input id=\"search-since\" type=\"date\" name=\"since\" value=\"{}\" aria-label=\"開始日\"> 〜 \
         <input id=\"search-until\" type=\"date\" name=\"until\" value=\"{}\" aria-label=\"終了日\"></p>\n\
         <p>タグ選択:\n\
         <label><input type=\"radio\" name=\"tag_mode\" value=\"and\"{and_checked}> すべて含む (AND)</label>\n\
         <label><input type=\"radio\" name=\"tag_mode\" value=\"or\"{or_checked}> いずれか含む (OR)</label>\n\
         <div class=\"tag-checkboxes\">{checks}</div></p>\n\
         <p><input type=\"submit\" value=\"検索する\"> <a href=\"{clear_href}\">条件をクリア</a></p>\n\
         <p><small>検索式ヒント: <code>tag:rust</code> / <code>title:語句</code> / <code>since:YYYY-MM-DD</code> / <code>until:YYYY-MM-DD</code> / <code>AND</code> / <code>OR</code> / <code>NOT</code> / <code>-除外語</code> / <code>( )</code> がそのまま使えます。</small></p>\n\
         </form>\n",
        escape_html(&params.q),
        escape_html(&params.since),
        escape_html(&params.until),
    )
}

/// `GET /search` — 通常ページ・日記と Twitter 日記を分離した複合検索・タグ・期間絞り込み。
pub async fn show_search(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let session = current_session(&state, &cookies);
    let all_pages = collect_pages(&state.content_dir);
    let params = parse_search_params(raw_query.as_deref());
    let scoped_pages: Vec<PageSummary> = all_pages
        .into_iter()
        .filter(|p| match params.scope {
            SearchScope::Regular => !p.slug.starts_with("twitter/"),
            SearchScope::Twitter => is_twitter_diary_page(p),
        })
        .collect();
    let all_tags = collect_tag_counts(&scoped_pages);
    let parsed = parse_search_query(&params.q);
    let mut warnings = parsed.warnings;

    let since_valid = if params.since.is_empty() {
        None
    } else if is_valid_diary_date(&params.since) {
        Some(params.since.as_str())
    } else {
        warnings.push("開始日 (since) は YYYY-MM-DD 形式で指定してください。".to_string());
        None
    };
    let until_valid = if params.until.is_empty() {
        None
    } else if is_valid_diary_date(&params.until) {
        Some(params.until.as_str())
    } else {
        warnings.push("終了日 (until) は YYYY-MM-DD 形式で指定してください。".to_string());
        None
    };

    let mut snippet_terms = Vec::new();
    if let Some(ref expr) = parsed.expr {
        collect_snippet_terms(expr, &mut snippet_terms);
    }

    let has_filter = parsed.expr.is_some()
        || !params.tags.is_empty()
        || since_valid.is_some()
        || until_valid.is_some();

    let mut matches: Vec<&PageSummary> = scoped_pages
        .iter()
        .filter(|page| {
            if let Some(ref expr) = parsed.expr
                && !eval_query(expr, page)
            {
                return false;
            }
            if !params.tags.is_empty() {
                let tag_ok = match params.tag_mode {
                    TagMode::And => params
                        .tags
                        .iter()
                        .all(|t| page.tags.iter().any(|pt| pt.eq_ignore_ascii_case(t))),
                    TagMode::Or => params
                        .tags
                        .iter()
                        .any(|t| page.tags.iter().any(|pt| pt.eq_ignore_ascii_case(t))),
                };
                if !tag_ok {
                    return false;
                }
            }
            if let Some(s) = since_valid
                && !page.post_date().is_some_and(|d| d >= s)
            {
                return false;
            }
            if let Some(u) = until_valid
                && !page.post_date().is_some_and(|d| d <= u)
            {
                return false;
            }
            true
        })
        .collect();

    matches.sort_by(|a, b| {
        b.post_date()
            .cmp(&a.post_date())
            .then_with(|| b.modified.cmp(&a.modified))
    });

    let page_heading = match params.scope {
        SearchScope::Regular => "サイト内検索・タグ一覧",
        SearchScope::Twitter => "Twitter 日記 検索・タグ一覧",
    };
    let page_title = match params.scope {
        SearchScope::Regular => "サイト内検索",
        SearchScope::Twitter => "Twitter 日記検索",
    };
    let tags_heading = match params.scope {
        SearchScope::Regular => "すべてのタグ（通常ページ・日記）",
        SearchScope::Twitter => "Twitter 日記のタグ",
    };
    let is_tw_scope = params.scope == SearchScope::Twitter;

    let mut body = format!("<h1>{page_heading}</h1>\n");
    body.push_str(&render_search_page_form(&params, &all_tags));

    for warn in &warnings {
        body.push_str(&format!(
            "<div class='notice error'>{}</div>\n",
            escape_html(warn)
        ));
    }

    if has_filter {
        let mut conds = Vec::new();
        if !params.q.is_empty() {
            conds.push(format!("式: <code>{}</code>", escape_html(&params.q)));
        }
        if !params.tags.is_empty() {
            let joiner = match params.tag_mode {
                TagMode::And => " AND ",
                TagMode::Or => " OR ",
            };
            let joined = params
                .tags
                .iter()
                .map(|t| escape_html(t))
                .collect::<Vec<_>>()
                .join(joiner);
            conds.push(format!("タグ: {joined}"));
        }
        if let Some(s) = since_valid {
            conds.push(format!("{} 以降", escape_html(s)));
        }
        if let Some(u) = until_valid {
            conds.push(format!("{} 以前", escape_html(u)));
        }

        body.push_str(&format!(
            "<p>{} の検索結果: <strong>{}</strong> 件</p>\n",
            conds.join(" / "),
            matches.len()
        ));

        if matches.is_empty() {
            body.push_str("<div class='entry'><p>該当するページは見つかりませんでした。</p></div>\n");
        } else {
            for page in matches {
                let snippet = make_search_snippet(&page.body_text, &snippet_terms);
                let meta = render_page_meta_bar_for(page.post_date(), &page.tags, None, is_tw_scope);
                body.push_str(&format!(
                    "<div class='entry'>\n<h2><a href=\"{}\">{}</a></h2>\n{}\n<p>{}</p>\n</div>\n",
                    escape_html(&page.url),
                    escape_html(&page.title),
                    meta,
                    escape_html(&snippet)
                ));
            }
        }
    } else {
        body.push_str("<p>キーワード・期間・タグチェックボックスを指定して検索するか、下のタグをクリックして絞り込めます。</p>\n");
    }

    body.push_str(&format!("<h2>{tags_heading}</h2>\n"));
    body.push_str(&render_tags_html_for(&scoped_pages, params.scope));

    let cal_ym = parse_year_month(params.cal.as_deref());

    render_layout_for_month(
        &state,
        LayoutPage {
            page_title,
            content_html: &body,
            show_breadcrumbs: true,
            status: StatusCode::OK,
            session: session.as_ref(),
            edit_slug: None,
        },
        cal_ym,
    )
}

/// UTF-8 文字単位（`Vec<char>`）で安全に本文スニペットを切り出す（日本語のマルチバイト境界でパニックしない）。
pub fn make_search_snippet(markdown: &str, terms: &[String]) -> String {
    let cleaned = strip_leading_h1_and_tag_comments(markdown);
    let normalized: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = normalized.chars().collect();
    if chars.is_empty() {
        return String::new();
    }

    let lower_chars: Vec<char> = chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();
    let match_pos = terms.iter().find_map(|term| {
        let needle: Vec<char> = term.chars().collect();
        if needle.is_empty() || needle.len() > lower_chars.len() {
            return None;
        }
        // `windows()` はスライス上を固定長で滑らせるイテレータ（C++ の先頭から `search` するイメージ）。
        lower_chars.windows(needle.len()).position(|w| w == needle.as_slice())
    });

    let start = match_pos.map(|idx| idx.saturating_sub(25)).unwrap_or(0);
    let end = (start + 110).min(chars.len());
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    for ch in &chars[start..end] {
        out.push(*ch);
    }
    if end < chars.len() {
        out.push_str("...");
    }
    out
}

// ------------------------------------------------------------------
// RSS 2.0 配信 (`/rss.xml`, `/feed.xml` — 日記・Twitter 日記統合)
// ------------------------------------------------------------------

const RSS_ITEM_LIMIT: usize = 30;
const RSS_DESCRIPTION_MAX_CHARS: usize = 500;

fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        // XML 1.0 で禁止されている制御文字を取り除き、パーサエラーを防ぐ
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_rss_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(ref base) = state.comments.smtp.site_base_url {
        return base.trim_end_matches('/').to_string();
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| matches!(*s, "http" | "https"))
        .unwrap_or(if state.auth.cookie_secure {
            "https"
        } else {
            "http"
        });
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 253
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        })
        .unwrap_or("localhost");
    format!("{proto}://{host}")
}

fn build_rss_description(page: &PageSummary) -> String {
    let raw = if is_twitter_diary_page(page) {
        crate::twitter::extract_twitter_diary_prose_full(&page.body_text)
    } else {
        strip_leading_h1_and_tag_comments(&page.body_text)
    };
    let normalized: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() <= RSS_DESCRIPTION_MAX_CHARS {
        normalized
    } else {
        let mut out: String = chars.into_iter().take(RSS_DESCRIPTION_MAX_CHARS).collect();
        out.push('…');
        out
    }
}

fn rss_item_pub_date(page: &PageSummary) -> DateTime<chrono::FixedOffset> {
    let jst = crate::twitter::jst_offset();
    let modified_jst = DateTime::<Utc>::from(page.modified).with_timezone(&jst);
    if let Some(date_str) = page.post_date()
        && let Ok(date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
    {
        // 再タグ付け等で更新日時だけ変わっている過去記事は、記事日付を優先して時系列を保つ
        if modified_jst.date_naive() == date {
            return modified_jst;
        }
        if let Some(noon) = date.and_hms_opt(12, 0, 0)
            && let Some(dt) = jst.from_local_datetime(&noon).single()
        {
            return dt;
        }
    }
    modified_jst
}

/// `GET /rss.xml`・`/feed.xml` — 通常日記 (`diary/*`) と Twitter 日記 (`twitter/*`) を統合した RSS 2.0 フィード。
pub async fn show_rss_feed(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let base_url = resolve_rss_base_url(&state, &headers);
    let site_meta = state.site_config.resolve("");
    let jst = crate::twitter::jst_offset();

    let mut entries: Vec<PageSummary> = collect_pages(&state.content_dir)
        .into_iter()
        .filter(|p| {
            (p.slug.starts_with("diary/") && p.slug != "diary/index") || is_twitter_diary_page(p)
        })
        .collect();
    entries.sort_by(|a, b| {
        b.post_date()
            .cmp(&a.post_date())
            .then_with(|| b.modified.cmp(&a.modified))
            .then_with(|| b.slug.cmp(&a.slug))
    });
    entries.truncate(RSS_ITEM_LIMIT);

    let last_build = entries
        .first()
        .map(rss_item_pub_date)
        .unwrap_or_else(|| Utc::now().with_timezone(&jst));

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">\n\
         <channel>\n\
         <title>{}</title>\n\
         <link>{}/</link>\n\
         <description>{}</description>\n\
         <language>ja</language>\n\
         <lastBuildDate>{}</lastBuildDate>\n\
         <atom:link href=\"{}/rss.xml\" rel=\"self\" type=\"application/rss+xml\"/>\n",
        escape_xml(&site_meta.site_title),
        escape_xml(&base_url),
        escape_xml(&site_meta.site_comment),
        escape_xml(&last_build.to_rfc2822()),
        escape_xml(&base_url),
    );

    for page in &entries {
        let item_url = format!("{base_url}{}", page.url);
        let pub_date = rss_item_pub_date(page).to_rfc2822();
        let desc = build_rss_description(page);
        let kind_cat = if is_twitter_diary_page(page) {
            "Twitter日記"
        } else {
            "日記"
        };

        xml.push_str(&format!(
            "<item>\n\
             <title>{}</title>\n\
             <link>{}</link>\n\
             <guid isPermaLink=\"true\">{}</guid>\n\
             <pubDate>{}</pubDate>\n\
             <category>{}</category>\n",
            escape_xml(&page.title),
            escape_xml(&item_url),
            escape_xml(&item_url),
            escape_xml(&pub_date),
            escape_xml(kind_cat),
        ));
        for tag in &page.tags {
            if !tag.eq_ignore_ascii_case(kind_cat) {
                xml.push_str(&format!("<category>{}</category>\n", escape_xml(tag)));
            }
        }
        xml.push_str(&format!(
            "<description>{}</description>\n</item>\n",
            escape_xml(&desc)
        ));
    }

    xml.push_str("</channel>\n</rss>\n");

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/rss+xml; charset=UTF-8")],
        xml,
    )
        .into_response()
}
