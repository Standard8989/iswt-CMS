use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use minijinja::{Environment, Value, context};
use pulldown_cmark::{Options, Parser, html};
use tower_http::services::ServeDir;

#[derive(Clone)]
struct AppState {
    site_title: String,
    site_comment: String,
    author: String,
    content_dir: PathBuf,
    template_path: PathBuf,
}

#[derive(Clone, Debug)]
struct PageSummary {
    url: String,
    title: String,
    modified: SystemTime,
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);

    let state = Arc::new(AppState {
        site_title: "Standard".to_string(),
        site_comment: "Standard's homepage".to_string(),
        author: "standard".to_string(),
        content_dir: PathBuf::from("content"),
        template_path: PathBuf::from("templates/layout.html"),
    });

    let app = Router::new()
        .route("/", get(show_index))
        .route("/pagelist", get(show_pagelist))
        .route("/pagelist.html", get(show_pagelist))
        .route("/{*path}", get(show_page))
        .nest_service("/styles", ServeDir::new("static/styles"))
        .with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("iswt-CMS listening on http://{addr}/");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("server error");
}

async fn show_index(State(state): State<Arc<AppState>>) -> Response {
    render_markdown_page(&state, "index", false).await
}

async fn show_page(
    State(state): State<Arc<AppState>>,
    AxumPath(raw_path): AxumPath<String>,
) -> Response {
    let Some(slug) = normalize_slug(&raw_path) else {
        return render_not_found(&state, &raw_path).await;
    };
    render_markdown_page(&state, &slug, true).await
}

async fn show_pagelist(State(state): State<Arc<AppState>>) -> Response {
    let pages = collect_pages(&state.content_dir);
    let mut body = String::from("<h1>ページ一覧</h1>\n<ul>\n");
    for page in &pages {
        body.push_str(&format!(
            "  <li><a href=\"{}\">{}</a></li>\n",
            escape_html(&page.url),
            escape_html(&page.title)
        ));
    }
    body.push_str("</ul>\n");

    render_layout(&state, "ページ一覧", &body, true, StatusCode::OK)
}

async fn render_markdown_page(
    state: &AppState,
    slug: &str,
    show_breadcrumbs: bool,
) -> Response {
    let Some(md_path) = resolve_content_file(&state.content_dir, slug) else {
        return render_not_found(state, slug).await;
    };

    let Ok(markdown) = fs::read_to_string(&md_path) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to read page").into_response();
    };

    let page_title = extract_title(&markdown).unwrap_or_else(|| slug.to_string());
    let content_html = render_markdown(&markdown);
    render_layout(state, &page_title, &content_html, show_breadcrumbs, StatusCode::OK)
}

async fn render_not_found(state: &AppState, label: &str) -> Response {
    let body = format!(
        "<div class='entry'>\n<h2>404 Not Found</h2>\n<p>ページ <code>{}</code> が見つかりませんでした。</p>\n</div>\n",
        escape_html(label)
    );
    render_layout(state, "Not Found", &body, true, StatusCode::NOT_FOUND)
}

fn render_layout(
    state: &AppState,
    page_title: &str,
    content_html: &str,
    show_breadcrumbs: bool,
    status: StatusCode,
) -> Response {
    let Ok(template_src) = fs::read_to_string(&state.template_path) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Missing layout.html").into_response();
    };

    let menu_html = fs::read_to_string(state.content_dir.join("menu.md"))
        .map(|s| render_markdown(&s))
        .unwrap_or_default();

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

    match rendered {
        Ok(html) => (status, Html(html)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template render error: {err}"),
        )
            .into_response(),
    }
}

/// Normalizes a request path into a safe content slug, blocking traversal.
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

fn collect_pages(content_dir: &Path) -> Vec<PageSummary> {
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
        if path.parent() == Some(root) && (name_str == "menu.md" || name_str == "pagelist.md") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_no_ext = rel.with_extension("");
        let slug = rel_no_ext.to_string_lossy().replace('\\', "/");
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

fn render_markdown(markdown: &str) -> String {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    let parser = Parser::new_ext(markdown, opts);
    let mut out = String::new();
    html::push_html(&mut out, parser);
    out
}

fn escape_html(input: &str) -> String {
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
}
