//! ディレクトリごとのサイトタイトル・コメント管理モジュール (`data/site_config.json`)。
//!
//! - `content/` 配下の各ディレクトリ（例: `""` ルート, `"dev"`, `"diary"`, `"dev/rust"`）ごとに
//!   `site_title` と `site_comment` をブラウザから編集・保存できる。
//! - 未設定のサブディレクトリは親ディレクトリ（最終的にルート既定値）の設定を継承する。

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    extract::{Form, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use tower_cookies::Cookies;

use crate::{
    AppState,
    auth::{require_admin, verify_csrf},
    content::write_atomic,
    render::{LayoutPage, escape_html, render_layout, render_message_page},
};

pub const DEFAULT_LEFT_PANE_WIDTH: &str = "11.5em";
pub const DEFAULT_RIGHT_PANE_WIDTH: &str = "14.5em";

/// 左右ペイン内タイトルの折り返し無効時の振る舞い。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NowrapBehavior {
    #[default]
    Ellipsis,
    Expand,
}

/// サイト全体のペイン幅・タイトル表示設定 (`data/layout_config.json`)。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteLayoutConfig {
    pub left_pane_width: String,
    pub right_pane_width: String,
    pub wrap_pane_titles: bool,
    pub nowrap_behavior: NowrapBehavior,
}

impl Default for SiteLayoutConfig {
    fn default() -> Self {
        Self {
            left_pane_width: DEFAULT_LEFT_PANE_WIDTH.to_string(),
            right_pane_width: DEFAULT_RIGHT_PANE_WIDTH.to_string(),
            wrap_pane_titles: true,
            nowrap_behavior: NowrapBehavior::Ellipsis,
        }
    }
}

impl SiteLayoutConfig {
    /// CSS クラス名を返す (`pane-titles-wrap` / `pane-titles-ellipsis` / `pane-titles-expand`)。
    pub fn pane_mode_class(&self) -> &'static str {
        if self.wrap_pane_titles {
            "pane-titles-wrap"
        } else {
            match self.nowrap_behavior {
                NowrapBehavior::Ellipsis => "pane-titles-ellipsis",
                NowrapBehavior::Expand => "pane-titles-expand",
            }
        }
    }

    pub fn sanitize(&mut self) {
        self.left_pane_width = sanitize_css_length(&self.left_pane_width)
            .unwrap_or_else(|| DEFAULT_LEFT_PANE_WIDTH.to_string());
        self.right_pane_width = sanitize_css_length(&self.right_pane_width)
            .unwrap_or_else(|| DEFAULT_RIGHT_PANE_WIDTH.to_string());
    }
}

/// ペイン幅入力を安全な CSS 長さ (`px` / `em` / `rem`) へ正規化する（CSS インジェクション防止）。
///
/// - 単位省略時は `px` として扱う（例: `"220"` -> `Some("220px")`）。
/// - `px` は `100..=600`、`em` / `rem` は `6..=40` の範囲のみ許可。
pub fn sanitize_css_length(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 20 {
        return None;
    }

    let (num_str, unit) = if let Some(s) = trimmed.strip_suffix("rem") {
        (s.trim(), "rem")
    } else if let Some(s) = trimmed.strip_suffix("em") {
        (s.trim(), "em")
    } else if let Some(s) = trimmed.strip_suffix("px") {
        (s.trim(), "px")
    } else {
        (trimmed.as_str(), "px")
    };

    if num_str.is_empty()
        || !num_str
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.')
        || num_str.matches('.').count() > 1
    {
        return None;
    }

    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() {
        return None;
    }

    let in_range = match unit {
        "px" => (100.0..=600.0).contains(&val),
        "em" | "rem" => (6.0..=40.0).contains(&val),
        _ => false,
    };
    if !in_range {
        return None;
    }

    // 末尾不要ゼロを落としてスッキリ表記にする
    let formatted_num = if (val.fract()).abs() < 1e-6 {
        format!("{}", val.round() as u64)
    } else {
        format!("{:.2}", val)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    };
    Some(format!("{formatted_num}{unit}"))
}

pub struct SiteLayoutState {
    file_path: PathBuf,
    inner: Mutex<SiteLayoutConfig>,
}

impl SiteLayoutState {
    pub fn load(file_path: PathBuf) -> Self {
        let mut cfg = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<SiteLayoutConfig>(&s).ok())
            .unwrap_or_default();
        cfg.sanitize();
        Self {
            file_path,
            inner: Mutex::new(cfg),
        }
    }

    pub fn get(&self) -> SiteLayoutConfig {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn save(&self, mut next: SiteLayoutConfig) -> std::io::Result<()> {
        next.sanitize();
        let json = serde_json::to_vec_pretty(&next)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        write_atomic(&self.file_path, &json)?;
        *guard = next;
        Ok(())
    }
}

/// 1 ディレクトリ分の表示設定。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMeta {
    pub site_title: String,
    pub site_comment: String,
}

/// サイト全体のディレクトリ設定 (`data/site_config.json`) をスレッド安全に保持する。
pub struct SiteConfigState {
    file_path: PathBuf,
    default_meta: SiteMeta,
    /// キーは正規化済みディレクトリパス（ルートは `""`、サブディレクトリは `"dev"` や `"dev/rust"`）。
    dirs: Mutex<BTreeMap<String, SiteMeta>>,
}

impl SiteConfigState {
    pub fn load(file_path: PathBuf, default_title: &str, default_comment: &str) -> Self {
        let dirs = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, SiteMeta>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            default_meta: SiteMeta {
                site_title: default_title.to_string(),
                site_comment: default_comment.to_string(),
            },
            dirs: Mutex::new(dirs),
        }
    }

    /// 指定ディレクトリ（例: `"dev/rust"`）に対して最も近い設定を親方向へ辿って解決する。
    pub fn resolve(&self, dir_key: &str) -> SiteMeta {
        let guard = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        let mut cur = dir_key.trim_matches('/');
        loop {
            if let Some(found) = guard.get(cur) {
                return found.clone();
            }
            if cur.is_empty() {
                break;
            }
            cur = cur.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("");
        }
        self.default_meta.clone()
    }

    pub fn get_exact(&self, dir_key: &str) -> Option<SiteMeta> {
        let guard = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(dir_key).cloned()
    }

    pub fn list_all(&self) -> Vec<(String, SiteMeta)> {
        let guard = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn set_dir(&self, dir_key: &str, meta: SiteMeta) -> std::io::Result<()> {
        let mut guard = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(dir_key.to_string(), meta);
        let json = serde_json::to_vec_pretty(&*guard)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.file_path, &json)
    }

    pub fn remove_dir(&self, dir_key: &str) -> std::io::Result<bool> {
        let mut guard = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        let removed = guard.remove(dir_key).is_some();
        if removed {
            let json = serde_json::to_vec_pretty(&*guard)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            write_atomic(&self.file_path, &json)?;
        }
        Ok(removed)
    }
}

/// コンテンツの実ファイルパスから、親ディレクトリ設定キー (`""`, `"dev"`, `"dev/rust"`, ...) を求める。
pub fn dir_key_from_content_path(content_dir: &Path, md_path: &Path) -> String {
    let Ok(rel) = md_path.strip_prefix(content_dir) else {
        return String::new();
    };
    let Some(parent) = rel.parent() else {
        return String::new();
    };
    let raw = parent.to_string_lossy().replace('\\', "/");
    if raw == "." {
        String::new()
    } else {
        raw.trim_matches('/').to_string()
    }
}

/// フォーム入力やクエリのディレクトリ文字列を正規化・安全検証する（ルートは `Some("")`）。
pub fn normalize_dir_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') || seg.starts_with('_') {
            return None;
        }
        if seg.contains('\\')
            || seg.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '<' | '>' | ':'))
        {
            return None;
        }
        parts.push(seg);
    }
    if matches!(parts[0], "_admin" | "styles" | "data" | "pagelist" | "search") {
        return None;
    }
    Some(parts.join("/"))
}

fn collect_content_dirs(content_dir: &Path) -> Vec<String> {
    let mut out = vec![String::new()];
    collect_dirs_recursive(content_dir, content_dir, &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_dirs_recursive(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name.starts_with('_') {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if !key.is_empty() {
                out.push(key);
            }
        }
        collect_dirs_recursive(root, &path, out);
    }
}

#[derive(Deserialize)]
pub struct SiteAdminQuery {
    pub dir: Option<String>,
    pub saved: Option<String>,
}

#[derive(Deserialize)]
pub struct SiteSaveForm {
    csrf_token: String,
    dir: String,
    site_title: String,
    site_comment: String,
}

#[derive(Deserialize)]
pub struct SiteDeleteForm {
    csrf_token: String,
    dir: String,
}

#[derive(Deserialize)]
pub struct SiteLayoutForm {
    csrf_token: String,
    left_pane_width: String,
    right_pane_width: String,
    wrap_pane_titles: String,
    nowrap_behavior: String,
}

/// `GET /_admin/site` — ディレクトリ別の `site_title` / `site_comment` 設定画面。
pub async fn show_site_admin(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(query): Query<SiteAdminQuery>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };

    let target_dir = query
        .dir
        .as_deref()
        .and_then(normalize_dir_key)
        .unwrap_or_default();
    let saved = query.saved.as_deref() == Some("1");
    render_site_admin_page(&state, &session, &target_dir, None, None, saved, None)
}

/// `POST /_admin/site` — 指定ディレクトリの `site_title` / `site_comment` を保存する。
pub async fn post_save_site(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<SiteSaveForm>,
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

    let Some(dir_key) = normalize_dir_key(&form.dir) else {
        return render_site_admin_page(
            &state,
            &session,
            &form.dir,
            Some(&form.site_title),
            Some(&form.site_comment),
            false,
            Some("ディレクトリパスに使えない文字または予約名が含まれています。"),
        );
    };

    let clean_title = form.site_title.trim();
    if clean_title.is_empty() {
        return render_site_admin_page(
            &state,
            &session,
            &dir_key,
            Some(&form.site_title),
            Some(&form.site_comment),
            false,
            Some("サイトタイトルは空にできません。"),
        );
    }

    let meta = SiteMeta {
        site_title: clean_title.to_string(),
        site_comment: form.site_comment.trim().to_string(),
    };
    if let Err(err) = state.site_config.set_dir(&dir_key, meta) {
        return render_site_admin_page(
            &state,
            &session,
            &dir_key,
            Some(&form.site_title),
            Some(&form.site_comment),
            false,
            Some(&format!("保存に失敗しました: {err}")),
        );
    }

    let redir = if dir_key.is_empty() {
        "/_admin/site?saved=1".to_string()
    } else {
        format!("/_admin/site?dir={}&saved=1", crate::blog::url_encode(&dir_key))
    };
    Redirect::to(&redir).into_response()
}

/// `POST /_admin/site/delete` — サブディレクトリの個別設定を削除し、親ディレクトリの継承に戻す。
pub async fn post_delete_site(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<SiteDeleteForm>,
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

    let Some(dir_key) = normalize_dir_key(&form.dir) else {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::BAD_REQUEST,
            "不正な指定",
            "無効なディレクトリパスです。",
        );
    };

    if dir_key.is_empty() {
        return render_site_admin_page(
            &state,
            &session,
            "",
            None,
            None,
            false,
            Some("ルート全体の設定は削除できません（上書き編集してください）。"),
        );
    }

    let _ = state.site_config.remove_dir(&dir_key);
    Redirect::to("/_admin/site?saved=1").into_response()
}

/// `POST /_admin/site/layout` — 全ページ共通の左右ペイン幅・タイトル折り返し設定を保存する。
pub async fn post_save_layout(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<SiteLayoutForm>,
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

    let left_raw = form.left_pane_width.trim();
    let left_width = if left_raw.is_empty() {
        DEFAULT_LEFT_PANE_WIDTH.to_string()
    } else if let Some(valid) = sanitize_css_length(left_raw) {
        valid
    } else {
        return render_site_admin_page(
            &state,
            &session,
            "",
            None,
            None,
            false,
            Some("左ペイン幅は 6〜40em / rem または 100〜600px の形式で指定してください。"),
        );
    };

    let right_raw = form.right_pane_width.trim();
    let right_width = if right_raw.is_empty() {
        DEFAULT_RIGHT_PANE_WIDTH.to_string()
    } else if let Some(valid) = sanitize_css_length(right_raw) {
        valid
    } else {
        return render_site_admin_page(
            &state,
            &session,
            "",
            None,
            None,
            false,
            Some("右ペイン幅は 6〜40em / rem または 100〜600px の形式で指定してください。"),
        );
    };

    let wrap_pane_titles = form.wrap_pane_titles.trim() != "0";
    let nowrap_behavior = match form.nowrap_behavior.trim() {
        "expand" => NowrapBehavior::Expand,
        _ => NowrapBehavior::Ellipsis,
    };

    let cfg = SiteLayoutConfig {
        left_pane_width: left_width,
        right_pane_width: right_width,
        wrap_pane_titles,
        nowrap_behavior,
    };
    if let Err(err) = state.site_layout.save(cfg) {
        return render_site_admin_page(
            &state,
            &session,
            "",
            None,
            None,
            false,
            Some(&format!("ペイン設定の保存に失敗しました: {err}")),
        );
    }

    Redirect::to("/_admin/site?saved=1").into_response()
}

fn render_site_admin_page(
    state: &AppState,
    session: &crate::auth::AdminSession,
    dir_key: &str,
    title_override: Option<&str>,
    comment_override: Option<&str>,
    saved: bool,
    error_msg: Option<&str>,
) -> Response {
    let exact = state.site_config.get_exact(dir_key);
    let resolved = state.site_config.resolve(dir_key);
    let title_val = title_override.unwrap_or(&resolved.site_title);
    let comment_val = comment_override.unwrap_or(&resolved.site_comment);

    let mut html = String::from("<div class='entry'>\n<h2>サイト・ディレクトリ設定</h2>\n");
    if saved {
        html.push_str("<div class='notice'>設定を保存しました。</div>\n");
    }
    if let Some(err) = error_msg {
        html.push_str(&format!("<div class='notice error'>{}</div>\n", escape_html(err)));
    }

    let dir_label = if dir_key.is_empty() {
        "(ルート全体 /)"
    } else {
        dir_key
    };
    let status_note = if exact.is_some() {
        "個別設定済み"
    } else {
        "親／既定値を継承中（保存すると個別設定になります）"
    };

    html.push_str(&format!(
        "<p>対象ディレクトリ: <code>{}</code> — <small>{}</small></p>\n\
         <form class='cms-form' method='post' action='/_admin/site'>\n\
         <input type='hidden' name='csrf_token' value='{}'>\n\
         <p><label for='site-dir'>ディレクトリパス:</label><br>\n\
         <input id='site-dir' name='dir' type='text' size='36' value='{}' placeholder='空欄でルート全体 / 例: dev または diary'><br>\n\
         <small>空欄ならサイト全体（ルート <code>/</code>）、<code>dev</code> と入れると <code>/dev/</code> 配下に適用されます。</small></p>\n\
         <p><label for='site-title'>サイトタイトル (<code>h1.site-title</code>):</label><br>\n\
         <input id='site-title' name='site_title' type='text' size='44' value='{}' required></p>\n\
         <p><label for='site-comment'>サブタイトル / コメント (<code>div.subtitle</code>):</label><br>\n\
         <input id='site-comment' name='site_comment' type='text' size='56' value='{}'></p>\n\
         <p><input type='submit' value='設定を保存する'></p>\n\
         </form>\n",
        escape_html(dir_label),
        status_note,
        escape_html(&session.csrf_token),
        escape_html(dir_key),
        escape_html(title_val),
        escape_html(comment_val),
    ));

    if !dir_key.is_empty() && exact.is_some() {
        html.push_str(&format!(
            "<form class='cms-form' method='post' action='/_admin/site/delete'>\n\
             <input type='hidden' name='csrf_token' value='{}'>\n\
             <input type='hidden' name='dir' value='{}'>\n\
             <p><input type='submit' value='個別設定を解除して親を継承する'></p>\n\
             </form>\n",
            escape_html(&session.csrf_token),
            escape_html(dir_key)
        ));
    }

    // 全ページ共通の左右ペイン幅・タイトル折り返し設定フォーム
    let layout = state.site_layout.get();
    let wrap_yes_checked = if layout.wrap_pane_titles { " checked" } else { "" };
    let wrap_no_checked = if !layout.wrap_pane_titles { " checked" } else { "" };
    let ellipsis_checked = if layout.nowrap_behavior == NowrapBehavior::Ellipsis {
        " checked"
    } else {
        ""
    };
    let expand_checked = if layout.nowrap_behavior == NowrapBehavior::Expand {
        " checked"
    } else {
        ""
    };

    html.push_str(&format!(
        "<h3>ペイン幅・タイトル表示設定（全ページ共通）</h3>\n\
         <form class='cms-form' method='post' action='/_admin/site/layout'>\n\
         <input type='hidden' name='csrf_token' value='{}'>\n\
         <p><label for='left-pane-width'>左ペイン基本幅:</label>\n\
         <input id='left-pane-width' name='left_pane_width' type='text' size='12' value='{}' placeholder='11.5em'> \
         <label for='right-pane-width'>右ペイン基本幅:</label>\n\
         <input id='right-pane-width' name='right_pane_width' type='text' size='12' value='{}' placeholder='14.5em'><br>\n\
         <small>単位は <code>em</code> / <code>rem</code> (6〜40) または <code>px</code> (100〜600)、空欄なら既定値 (<code>11.5em</code> / <code>14.5em</code>)。</small></p>\n\
         <p><label>左右ペイン内タイトルの改行:</label><br>\n\
         <label class='check-label'><input type='radio' name='wrap_pane_titles' value='1'{wrap_yes_checked}> 改行して折り返す（標準）</label><br>\n\
         <label class='check-label'><input type='radio' name='wrap_pane_titles' value='0'{wrap_no_checked}> 改行せず 1 行に収める</label></p>\n\
         <p><label>改行しない場合の動き:</label><br>\n\
         <label class='check-label'><input type='radio' name='nowrap_behavior' value='ellipsis'{ellipsis_checked}> 途中で <code>...</code> に省略する</label><br>\n\
         <label class='check-label'><input type='radio' name='nowrap_behavior' value='expand'{expand_checked}> ペイン幅をタイトルに合わせて伸ばす</label></p>\n\
         <p><input type='submit' value='ペイン設定を保存する'></p>\n\
         </form>\n",
        escape_html(&session.csrf_token),
        escape_html(&layout.left_pane_width),
        escape_html(&layout.right_pane_width),
    ));

    // 既存ディレクトリと設定済み一覧を切り替えやすく並べる。
    let known_dirs = collect_content_dirs(&state.content_dir);
    let configured = state.site_config.list_all();

    html.push_str("<h3>既存のコンテンツディレクトリ</h3>\n<p>");
    for d in &known_dirs {
        let label = if d.is_empty() { "/ (ルート)" } else { d.as_str() };
        let url = if d.is_empty() {
            "/_admin/site".to_string()
        } else {
            format!("/_admin/site?dir={}", crate::blog::url_encode(d))
        };
        html.push_str(&format!(
            "<a class='tag-chip' href='{url}'>{}</a> ",
            escape_html(label)
        ));
    }
    html.push_str("</p>\n");

    if !configured.is_empty() {
        html.push_str("<h3>保存済みの設定一覧</h3>\n<ul>\n");
        for (k, meta) in configured {
            let label = if k.is_empty() { "/ (ルート)" } else { k.as_str() };
            let edit_url = if k.is_empty() {
                "/_admin/site".to_string()
            } else {
                format!("/_admin/site?dir={}", crate::blog::url_encode(&k))
            };
            html.push_str(&format!(
                "<li><code>{}</code>: <strong>{}</strong> — {} (<a href='{}'>編集</a>)</li>\n",
                escape_html(label),
                escape_html(&meta.site_title),
                escape_html(&meta.site_comment),
                edit_url
            ));
        }
        html.push_str("</ul>\n");
    }

    html.push_str("</div>\n");

    let status = if error_msg.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };

    render_layout(
        state,
        LayoutPage {
            page_title: "サイト設定",
            content_html: &html,
            show_breadcrumbs: true,
            status,
            session: Some(session),
            edit_slug: None,
        },
    )
}
