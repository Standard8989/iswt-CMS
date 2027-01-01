//! 画像・添付ファイルのアップロード・一覧・削除モジュール (`static/data/` -> `/data/...`)。
//!
//! ## セキュリティ設計
//! 1. **最低限のファイル名サニタイズ**: パス区切り (`/` `\`) や `..`・先頭 `.`・制御文字・OS 予約記号を拒否し、日本語やスペース等は許可する。
//! 2. **拡張子ホワイトリスト**: `.html` / `.svg` / `.js` などブラウザでスクリプト実行可能な形式を禁止し、
//!    画像・テキスト・アーカイブ等だけに制限することで Stored XSS を防ぐ。
//! 3. **サイズ上限**: 1 ファイルあたり 10 MiB を上限にし、巨大送信によるメモリ・ディスク枯渇を防ぐ。
//! 4. **アトミック書き込み**: `write_atomic` で一時ファイル経由の安全な配置を行う。

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json,
    extract::{Form, Multipart, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use tower_cookies::Cookies;

use crate::{
    AppState,
    auth::{AdminSession, require_admin, verify_csrf},
    content::write_atomic,
    render::{LayoutPage, escape_html, render_layout, render_message_page},
};

/// 1 回のアップロード上限（10 MiB）。
pub const MAX_UPLOAD_BYTES: usize = 10 * 1024 * 1024;

/// 日本語 (UTF-8 3B/文字) でも長めの名前を通しつつ Linux ext4 の 255B 上限内に収めるための上限。
const MAX_UPLOAD_FILENAME_BYTES: usize = 200;

/// 同一オリジン (`/data/...`) で安全に配信できる許可拡張子（`.svg` や `.html` は XSS 防止のため除外）。
const ALLOWED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "txt", "md", "pdf", "zip", "tar", "gz",
];

const IMAGE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp"];

#[derive(Deserialize)]
pub struct DeleteFileForm {
    csrf_token: String,
    filename: String,
}

/// アップロードされた生ファイル名から安全なファイル名だけを検証して取り出す。
///
/// 日本語・スペース・括弧など一般的な文字は通しつつ、パストラバーサル・隠しファイル・
/// 制御文字・Windows/OS 上の禁止記号・スクリプト実行可能な拡張子だけを弾く。
pub fn sanitize_upload_filename(raw: &str) -> Option<String> {
    // ブラウザや OS によってはパス付きで渡す場合があるため、末尾要素だけを取る。
    let base = raw.rsplit(['/', '\\']).next()?.trim();
    if base.is_empty() || base == "." || base == ".." || base.starts_with('.') {
        return None;
    }
    if base.len() > MAX_UPLOAD_FILENAME_BYTES {
        return None;
    }
    if base
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
    {
        return None;
    }
    let ext = base.rsplit('.').next()?.to_ascii_lowercase();
    if base.contains('.') && ALLOWED_EXTENSIONS.contains(&ext.as_str()) {
        Some(base.to_string())
    } else {
        None
    }
}

/// URL パスセグメント用のパーセントエンコード（空白も `+` ではなく `%20` にして `ServeDir` と整合させる）。
fn encode_url_path_segment(segment: &str) -> String {
    let mut out = String::new();
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_image_filename(name: &str) -> bool {
    let ext = name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    IMAGE_EXTENSIONS.contains(&ext.as_str())
}

/// 保存済みファイル名から `/data/...` URL と Markdown 貼り付け例を生成する。
pub fn build_markdown_snippet(name: &str) -> (String, String) {
    // スペース・括弧・日本語を含むファイル名でもリンクや Markdown 記法が壊れないようエンコードする。
    let url = format!("/data/{}", encode_url_path_segment(name));
    let md_label = name.replace('[', "\\[").replace(']', "\\]");
    let snippet = if is_image_filename(name) {
        format!("![{md_label}]({url})")
    } else {
        format!("[{md_label}]({url})")
    };
    (url, snippet)
}

/// 同名ファイルが既にあるとき、拡張子の前に `-2`, `-3` ... を付けて重複しないファイル名を作る。
pub fn resolve_unique_upload_filename(data_dir: &Path, safe_name: &str) -> Option<String> {
    if !data_dir.join(safe_name).exists() {
        return Some(safe_name.to_string());
    }
    let (stem, ext) = safe_name.rsplit_once('.')?;
    for n in 2..=999 {
        let suffix = format!("-{n}.{ext}");
        let max_stem_bytes = MAX_UPLOAD_FILENAME_BYTES.saturating_sub(suffix.len());
        let mut end = stem.len().min(max_stem_bytes);
        while end > 0 && !stem.is_char_boundary(end) {
            end -= 1;
        }
        if end == 0 {
            return None;
        }
        let candidate = format!("{}{}", &stem[..end], suffix);
        if !data_dir.join(&candidate).exists() {
            return Some(candidate);
        }
    }
    None
}

fn collect_uploaded_files(data_dir: &Path) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(data_dir) else {
        return Vec::new();
    };
    let mut files: Vec<(String, u64)> = entries
        .flatten()
        .filter_map(|entry| {
            let path: PathBuf = entry.path();
            if !path.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                return None;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            Some((name, size))
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn render_files_page(
    state: &AppState,
    session: &AdminSession,
    status: StatusCode,
    error_msg: Option<&str>,
) -> Response {
    let files = collect_uploaded_files(&state.data_dir);
    let mut body = String::from("<div class='entry'>\n<h2>ファイル管理 (/data/)</h2>\n");
    if let Some(err) = error_msg {
        body.push_str(&format!(
            "<div class='notice error'>{}</div>\n",
            escape_html(err)
        ));
    }

    body.push_str(&format!(
        "<form class='cms-form' method='post' action='/_admin/files/upload' enctype='multipart/form-data'>\n\
         <input type='hidden' name='csrf_token' value='{}'>\n\
         <p><label for='file'>ファイル選択（最大 10 MiB / 日本語・スペース等も可）:</label><br>\n\
         <input id='file' name='file' type='file' required></p>\n\
         <p><label><input type='checkbox' name='overwrite' value='1'> 同名ファイルがあれば上書きする</label></p>\n\
         <p><input type='submit' value='アップロード'></p>\n\
         <p><small>許可拡張子: png, jpg, jpeg, gif, webp, txt, md, pdf, zip, tar, gz</small></p>\n\
         </form>\n<hr>\n<h3>アップロード済みファイル</h3>\n",
        escape_html(&session.csrf_token)
    ));

    if files.is_empty() {
        body.push_str("<p>まだファイルはありません。</p>\n");
    } else {
        body.push_str("<table>\n<tr><th>ファイル</th><th>サイズ</th><th>Markdown 貼り付け例</th><th>操作</th></tr>\n");
        for (name, size) in files {
            let (url, snippet) = build_markdown_snippet(&name);
            body.push_str(&format!(
                "<tr>\n\
                 <td><a href='{}'>{}</a></td>\n\
                 <td>{} B</td>\n\
                 <td><code>{}</code></td>\n\
                 <td>\n\
                   <form class='inline-form' method='post' action='/_admin/files/delete' onsubmit=\"return confirm('削除しますか？');\">\n\
                     <input type='hidden' name='csrf_token' value='{}'>\n\
                     <input type='hidden' name='filename' value='{}'>\n\
                     <button type='submit' class='link-btn'>削除</button>\n\
                   </form>\n\
                 </td>\n\
                 </tr>\n",
                escape_html(&url),
                escape_html(&name),
                size,
                escape_html(&snippet),
                escape_html(&session.csrf_token),
                escape_html(&name),
            ));
        }
        body.push_str("</table>\n");
    }

    body.push_str("</div>\n");

    render_layout(
        state,
        LayoutPage {
            page_title: "ファイル管理",
            content_html: &body,
            show_breadcrumbs: true,
            status,
            session: Some(session),
            edit_slug: None,
        },
    )
}

#[derive(Serialize)]
struct UploadJsonOk {
    filename: String,
    url: String,
    snippet: String,
    is_image: bool,
}

#[derive(Serialize)]
struct UploadJsonErr {
    error: String,
}

/// 日記・通常ページ編集画面の本文欄に埋め込む「その場でアップロード＆ワンクリック挿入」パネルを生成する。
///
/// - ファイル選択・ドラッグ＆ドロップ・`Ctrl+V` 画像貼り付けから `/_admin/files/upload-json` へ送信し、
///   成功したらページ遷移なしでカーソル位置へ `![...](/data/...)` を差し込む。
/// - 既存の `/data/` ファイル一覧も折りたたみ内に並べ、ワンクリックで再挿入できるようにする。
pub fn render_editor_attachment_panel(
    state: &AppState,
    session: &AdminSession,
    textarea_id: &str,
) -> String {
    let files = collect_uploaded_files(&state.data_dir);
    let accept_attr = ALLOWED_EXTENSIONS
        .iter()
        .map(|ext| format!(".{ext}"))
        .collect::<Vec<_>>()
        .join(",");

    let mut list_html = String::new();
    for (name, size) in &files {
        let (url, snippet) = build_markdown_snippet(name);
        list_html.push_str(&format!(
            "<li><button type='button' class='link-btn editor-insert-btn' data-snippet='{}'>挿入</button> \
             <a href='{}' target='_blank' rel='noopener noreferrer'>{}</a> <small>({} B)</small></li>\n",
            escape_html(&snippet),
            escape_html(&url),
            escape_html(name),
            size
        ));
    }

    let empty_notice = if files.is_empty() {
        "<p class='editor-no-files'><small>まだアップロード済みファイルはありません。</small></p>\n"
    } else {
        ""
    };

    format!(
        "<div class='editor-attach' data-target='{}' data-csrf='{}'>\n\
         <div class='editor-attach-row'>\n\
         <label class='editor-file-label'>画像・ファイルを本文に挿入: \
         <input type='file' class='editor-file-input' multiple accept='{}'></label>\n\
         <span class='editor-attach-status' aria-live='polite'></span>\n\
         </div>\n\
         <div class='editor-video-row'>\n\
         <label class='editor-video-label'>YouTube / ニコニコ動画埋め込み: \
         <input type='text' class='editor-video-input' size='36' placeholder='例: https://youtu.be/... または sm9'></label>\n\
         <button type='button' class='editor-video-btn'>動画タグを挿入</button>\n\
         </div>\n\
         <div class='editor-attach-hint'><small>※ 選んだファイルはその場でアップロードされ、カーソル位置に <code>![...](/data/...)</code> が入ります（本文欄への画像貼り付け <code>Ctrl+V</code>・ドラッグ＆ドロップも対応 / 最大 10 MiB / <a href='/_admin/files' target='_blank' rel='noopener noreferrer'>ファイル管理</a>）。</small></div>\n\
         <details class='editor-existing-files'>\n\
         <summary>アップロード済みファイルから挿入 (<span class='editor-file-count'>{}</span>件)</summary>\n\
         {empty_notice}\
         <ul class='editor-file-list'>\n\
         {list_html}\
         </ul>\n\
         </details>\n\
         </div>\n\
         <script>\n\
         (function () {{\n\
         \tfunction init() {{\n\
         \t\tvar panel = document.querySelector(\".editor-attach[data-target='{}']\");\n\
         \t\tif (!panel || panel.dataset.bound === \"1\") return;\n\
         \t\tvar textarea = document.getElementById(panel.getAttribute(\"data-target\"));\n\
         \t\tif (!textarea) return;\n\
         \t\tpanel.dataset.bound = \"1\";\n\
         \t\tvar csrf = panel.getAttribute(\"data-csrf\") || \"\";\n\
         \t\tvar fileInput = panel.querySelector(\".editor-file-input\");\n\
         \t\tvar statusEl = panel.querySelector(\".editor-attach-status\");\n\
         \t\tvar fileList = panel.querySelector(\".editor-file-list\");\n\
         \t\tvar countEl = panel.querySelector(\".editor-file-count\");\n\
         \t\tvar emptyMsg = panel.querySelector(\".editor-no-files\");\n\
         \t\tvar videoInput = panel.querySelector(\".editor-video-input\");\n\
         \t\tvar videoBtn = panel.querySelector(\".editor-video-btn\");\n\
         \t\tvar hasCursor = false;\n\
         \t\tvar lastStart = 0;\n\
         \t\tvar lastEnd = 0;\n\
         \t\tfunction saveCursor() {{\n\
         \t\t\tif (typeof textarea.selectionStart === \"number\") {{\n\
         \t\t\t\thasCursor = true;\n\
         \t\t\t\tlastStart = textarea.selectionStart;\n\
         \t\t\t\tlastEnd = typeof textarea.selectionEnd === \"number\" ? textarea.selectionEnd : lastStart;\n\
         \t\t\t}}\n\
         \t\t}}\n\
         \t\t[\"focus\", \"click\", \"keyup\", \"mouseup\", \"select\", \"input\"].forEach(function (ev) {{\n\
         \t\t\ttextarea.addEventListener(ev, saveCursor);\n\
         \t\t}});\n\
         \t\tfunction setStatus(msg, isError) {{\n\
         \t\t\tif (!statusEl) return;\n\
         \t\t\tstatusEl.textContent = msg;\n\
         \t\t\tif (isError) {{ statusEl.classList.add(\"is-error\"); }} else {{ statusEl.classList.remove(\"is-error\"); }}\n\
         \t\t}}\n\
         \t\tfunction insertAtCursor(snippet) {{\n\
         \t\t\tvar start;\n\
         \t\t\tvar end;\n\
         \t\t\tif (document.activeElement === textarea && typeof textarea.selectionStart === \"number\") {{\n\
         \t\t\t\tstart = textarea.selectionStart;\n\
         \t\t\t\tend = typeof textarea.selectionEnd === \"number\" ? textarea.selectionEnd : start;\n\
         \t\t\t}} else if (hasCursor) {{\n\
         \t\t\t\tstart = lastStart;\n\
         \t\t\t\tend = lastEnd;\n\
         \t\t\t}} else {{\n\
         \t\t\t\tstart = textarea.value.length;\n\
         \t\t\t\tend = start;\n\
         \t\t\t}}\n\
         \t\t\tvar before = textarea.value.slice(0, start);\n\
         \t\t\tvar after = textarea.value.slice(end);\n\
         \t\t\tvar prefix = before.length > 0 && !before.endsWith(\"\\n\") ? \"\\n\" : \"\";\n\
         \t\t\tvar suffix = after.length > 0 && !after.startsWith(\"\\n\") ? \"\\n\" : \"\";\n\
         \t\t\tvar insertion = prefix + snippet + suffix;\n\
         \t\t\ttextarea.value = before + insertion + after;\n\
         \t\t\tvar pos = before.length + insertion.length;\n\
         \t\t\thasCursor = true;\n\
         \t\t\tlastStart = pos;\n\
         \t\t\tlastEnd = pos;\n\
         \t\t\ttextarea.focus();\n\
         \t\t\ttextarea.setSelectionRange(pos, pos);\n\
         \t\t}}\n\
         \t\tfunction pad2(n) {{ return n < 10 ? \"0\" + n : String(n); }}\n\
         \t\tfunction makePasteFilename(file) {{\n\
         \t\t\tvar orig = file && file.name ? file.name : \"\";\n\
         \t\t\tif (orig && !/^(image\\.(png|jpe?g|gif|webp)|blob)$/i.test(orig)) {{ return orig; }}\n\
         \t\t\tvar d = new Date();\n\
         \t\t\tvar stamp = d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + \"-\" + pad2(d.getHours()) + pad2(d.getMinutes()) + pad2(d.getSeconds());\n\
         \t\t\tvar ext = \"png\";\n\
         \t\t\tif (file && file.type) {{\n\
         \t\t\t\tif (file.type === \"image/jpeg\") ext = \"jpg\";\n\
         \t\t\t\telse if (file.type === \"image/gif\") ext = \"gif\";\n\
         \t\t\t\telse if (file.type === \"image/webp\") ext = \"webp\";\n\
         \t\t\t}}\n\
         \t\t\treturn \"paste-\" + stamp + \".\" + ext;\n\
         \t\t}}\n\
         \t\tfunction appendUploadedEntry(item) {{\n\
         \t\t\tif (!fileList) return;\n\
         \t\t\tif (emptyMsg) {{ emptyMsg.style.display = \"none\"; }}\n\
         \t\t\tvar li = document.createElement(\"li\");\n\
         \t\t\tvar btn = document.createElement(\"button\");\n\
         \t\t\tbtn.type = \"button\";\n\
         \t\t\tbtn.className = \"link-btn editor-insert-btn\";\n\
         \t\t\tbtn.setAttribute(\"data-snippet\", item.snippet);\n\
         \t\t\tbtn.textContent = \"挿入\";\n\
         \t\t\tvar link = document.createElement(\"a\");\n\
         \t\t\tlink.href = item.url;\n\
         \t\t\tlink.target = \"_blank\";\n\
         \t\t\tlink.rel = \"noopener noreferrer\";\n\
         \t\t\tlink.textContent = item.filename;\n\
         \t\t\tli.appendChild(btn);\n\
         \t\t\tli.appendChild(document.createTextNode(\" \"));\n\
         \t\t\tli.appendChild(link);\n\
         \t\t\tfileList.insertBefore(li, fileList.firstChild);\n\
         \t\t\tif (countEl) {{ countEl.textContent = String(fileList.children.length); }}\n\
         \t\t}}\n\
         \t\tasync function uploadFiles(files, isPaste) {{\n\
         \t\t\tif (!files || files.length === 0) return;\n\
         \t\t\tvar list = Array.prototype.slice.call(files);\n\
         \t\t\tfor (var i = 0; i < list.length; i++) {{\n\
         \t\t\t\tvar file = list[i];\n\
         \t\t\t\tvar uploadName = isPaste ? makePasteFilename(file) : (file.name || \"paste.png\");\n\
         \t\t\t\tsetStatus(\"アップロード中 (\" + (i + 1) + \"/\" + list.length + \"): \" + uploadName + \" ...\", false);\n\
         \t\t\t\tvar form = new FormData();\n\
         \t\t\t\tform.append(\"csrf_token\", csrf);\n\
         \t\t\t\tform.append(\"auto_rename\", \"1\");\n\
         \t\t\t\tform.append(\"file\", file, uploadName);\n\
         \t\t\t\ttry {{\n\
         \t\t\t\t\tvar res = await fetch(\"/_admin/files/upload-json\", {{ method: \"POST\", body: form, credentials: \"same-origin\" }});\n\
         \t\t\t\t\tvar data = await res.json().catch(function () {{ return {{}}; }});\n\
         \t\t\t\t\tif (!res.ok) {{\n\
         \t\t\t\t\t\tsetStatus(\"失敗: \" + (data.error || (\"HTTP \" + res.status)), true);\n\
         \t\t\t\t\t\treturn;\n\
         \t\t\t\t\t}}\n\
         \t\t\t\t\tinsertAtCursor(data.snippet);\n\
         \t\t\t\t\tappendUploadedEntry(data);\n\
         \t\t\t\t\tsetStatus(\"挿入しました: \" + data.filename, false);\n\
         \t\t\t\t}} catch (err) {{\n\
         \t\t\t\t\tsetStatus(\"通信エラー: \" + String(err), true);\n\
         \t\t\t\t\treturn;\n\
         \t\t\t\t}}\n\
         \t\t\t}}\n\
         \t\t}}\n\
         \tif (fileInput) {{\n\
         \t\tfileInput.addEventListener(\"change\", async function () {{\n\
         \t\t\tif (fileInput.files && fileInput.files.length > 0) {{\n\
         \t\t\t\ttry {{\n\
         \t\t\t\t\tawait uploadFiles(fileInput.files, false);\n\
         \t\t\t\t}} finally {{\n\
         \t\t\t\t\tfileInput.value = \"\";\n\
         \t\t\t\t}}\n\
         \t\t\t}}\n\
         \t\t}});\n\
         \t}}\n\
         \tpanel.addEventListener(\"click\", function (e) {{\n\
         \t\tvar target = e.target;\n\
         \t\tif (target && target.classList && target.classList.contains(\"editor-insert-btn\")) {{\n\
         \t\t\tvar snippet = target.getAttribute(\"data-snippet\");\n\
         \t\t\tif (snippet) {{\n\
         \t\t\t\tinsertAtCursor(snippet);\n\
         \t\t\t\tsetStatus(\"本文に挿入しました。\", false);\n\
         \t\t\t}}\n\
         \t\t}}\n\
         \t}});\n\
         \tfunction detectVideoSnippet(raw) {{\n\
         \t\tvar s = String(raw || \"\").trim();\n\
         \t\tif (!s) return \"\";\n\
         \t\tvar lower = s.toLowerCase();\n\
         \t\tif ((lower.indexOf(\"{{{{youtube:\") === 0 || lower.indexOf(\"{{{{nicovideo:\") === 0 || lower.indexOf(\"{{{{nico:\") === 0) && s.slice(-2) === \"}}}}\") return s;\n\
         \t\tif (/(?:^|\\/\\/|\\.)(nicovideo\\.jp|nico\\.ms)(?:\\/|$)/i.test(s)) return \"{{{{nicovideo:\" + s + \"}}}}\";\n\
         \t\tif (/(?:^|\\/\\/|\\.)(youtube\\.com|youtu\\.be|youtube-nocookie\\.com)(?:\\/|$)/i.test(s)) return \"{{{{youtube:\" + s + \"}}}}\";\n\
         \t\tif (/^(?:sm|nm|so|ss)\\d+$/i.test(s)) return \"{{{{nicovideo:\" + lower + \"}}}}\";\n\
         \t\tif (s.length === 11 && /^[A-Za-z0-9_-]+$/.test(s)) return \"{{{{youtube:\" + s + \"}}}}\";\n\
         \t\tif (/^\\d+$/.test(s)) return \"{{{{nicovideo:\" + s + \"}}}}\";\n\
         \t\treturn \"\";\n\
         \t}}\n\
         \tfunction insertVideoFromInput() {{\n\
         \t\tif (!videoInput) return;\n\
         \t\tvar snippet = detectVideoSnippet(videoInput.value);\n\
         \t\tif (!snippet) {{\n\
         \t\t\tsetStatus(\"YouTube / ニコニコ動画の URL または ID を入力してください。\", true);\n\
         \t\t\treturn;\n\
         \t\t}}\n\
         \t\tinsertAtCursor(snippet);\n\
         \t\tvideoInput.value = \"\";\n\
         \t\tsetStatus(\"動画埋め込みタグを挿入しました。\", false);\n\
         \t}}\n\
         \tif (videoBtn) {{\n\
         \t\tvideoBtn.addEventListener(\"click\", insertVideoFromInput);\n\
         \t}}\n\
         \tif (videoInput) {{\n\
         \t\tvideoInput.addEventListener(\"keydown\", function (e) {{\n\
         \t\t\tif (e.key === \"Enter\") {{\n\
         \t\t\t\te.preventDefault();\n\
         \t\t\t\tinsertVideoFromInput();\n\
         \t\t\t}}\n\
         \t\t}});\n\
         \t}}\n\
         \ttextarea.addEventListener(\"paste\", function (e) {{\n\
         \t\tvar cd = e.clipboardData;\n\
         \t\tif (!cd) return;\n\
         \t\tvar files = [];\n\
         \t\tif (cd.items) {{\n\
         \t\t\tfor (var i = 0; i < cd.items.length; i++) {{\n\
         \t\t\t\tif (cd.items[i].kind === \"file\") {{\n\
         \t\t\t\t\tvar f = cd.items[i].getAsFile();\n\
         \t\t\t\t\tif (f) files.push(f);\n\
         \t\t\t\t}}\n\
         \t\t\t}}\n\
         \t\t}} else if (cd.files && cd.files.length > 0) {{\n\
         \t\t\tfiles = Array.prototype.slice.call(cd.files);\n\
         \t\t}}\n\
         \t\tif (files.length > 0) {{\n\
         \t\t\te.preventDefault();\n\
         \t\t\tsaveCursor();\n\
         \t\t\tuploadFiles(files, true);\n\
         \t\t}}\n\
         \t}});\n\
         \ttextarea.addEventListener(\"dragover\", function (e) {{\n\
         \t\tif (e.dataTransfer && e.dataTransfer.types && Array.prototype.indexOf.call(e.dataTransfer.types, \"Files\") !== -1) {{\n\
         \t\t\te.preventDefault();\n\
         \t\t\ttextarea.classList.add(\"is-dragover\");\n\
         \t\t}}\n\
         \t}});\n\
         \ttextarea.addEventListener(\"dragleave\", function () {{ textarea.classList.remove(\"is-dragover\"); }});\n\
         \ttextarea.addEventListener(\"drop\", function (e) {{\n\
         \t\ttextarea.classList.remove(\"is-dragover\");\n\
         \t\tif (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {{\n\
         \t\t\te.preventDefault();\n\
         \t\t\tuploadFiles(e.dataTransfer.files, false);\n\
         \t\t}}\n\
         \t}});\n\
         \t}}\n\
         \tif (document.readyState === \"loading\") {{\n\
         \t\tdocument.addEventListener(\"DOMContentLoaded\", init);\n\
         \t}} else {{\n\
         \t\tinit();\n\
         \t}}\n\
         }})();\n\
         </script>\n",
        escape_html(textarea_id),
        escape_html(&session.csrf_token),
        escape_html(&accept_attr),
        files.len(),
        escape_html(textarea_id),
    )
}

/// `GET /_admin/files` — アップロード画面・添付ファイル一覧。
pub async fn show_files(State(state): State<Arc<AppState>>, cookies: Cookies) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };
    render_files_page(&state, &session, StatusCode::OK, None)
}

/// `POST /_admin/files/upload` と `POST /_admin/files/upload-json` で共有するアップロード処理。
async fn process_upload_multipart(
    state: &AppState,
    session: &AdminSession,
    mut multipart: Multipart,
    default_auto_rename: bool,
) -> Result<UploadJsonOk, (StatusCode, String)> {
    let mut csrf_token: Option<String> = None;
    let mut overwrite = false;
    let mut auto_rename: Option<bool> = None;
    let mut uploaded: Option<(String, Vec<u8>)> = None;

    // Multipart のパートを順に読み取る（`csrf_token` の位置が後ろでも動くように両方受け取ってから照合）。
    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or("").to_string();
        match field_name.as_str() {
            "csrf_token" => {
                if let Ok(text) = field.text().await {
                    csrf_token = Some(text);
                }
            }
            "overwrite" => {
                if let Ok(text) = field.text().await {
                    overwrite = text == "1" || text == "on" || text == "true";
                }
            }
            "auto_rename" => {
                if let Ok(text) = field.text().await {
                    auto_rename = Some(text == "1" || text == "on" || text == "true");
                }
            }
            "file" => {
                let raw_filename = field.file_name().unwrap_or("").to_string();
                let Ok(bytes) = field.bytes().await else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "ファイルデータの読み取りに失敗しました（サイズ上限超過の可能性）。".to_string(),
                    ));
                };
                if bytes.len() > MAX_UPLOAD_BYTES {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "ファイルサイズが 10 MiB を超えています。".to_string(),
                    ));
                }
                uploaded = Some((raw_filename, bytes.to_vec()));
            }
            _ => {}
        }
    }

    if !csrf_token
        .as_deref()
        .is_some_and(|t| verify_csrf(session, t))
    {
        return Err((
            StatusCode::FORBIDDEN,
            "不正なリクエスト（CSRF トークン不一致）です。".to_string(),
        ));
    }

    let Some((raw_name, data)) = uploaded else {
        return Err((
            StatusCode::BAD_REQUEST,
            "ファイルが選択されていません。".to_string(),
        ));
    };

    if data.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "空のファイルはアップロードできません。".to_string(),
        ));
    }

    let Some(safe_name) = sanitize_upload_filename(&raw_name) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "使用できない文字を含むか、許可されていない拡張子のファイル名です。".to_string(),
        ));
    };

    let use_auto_rename = auto_rename.unwrap_or(default_auto_rename);
    let final_name = if state.data_dir.join(&safe_name).exists() && !overwrite {
        if use_auto_rename {
            let Some(unique) = resolve_unique_upload_filename(&state.data_dir, &safe_name) else {
                return Err((
                    StatusCode::CONFLICT,
                    "同名ファイルの別名割り当て上限に達しました。ファイル名を変更してください。".to_string(),
                ));
            };
            unique
        } else {
            return Err((
                StatusCode::CONFLICT,
                "同名ファイルがすでに存在します。「上書きする」にチェックを入れてやり直してください。".to_string(),
            ));
        }
    } else {
        safe_name
    };

    let target = state.data_dir.join(&final_name);
    if let Err(err) = write_atomic(&target, &data) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("保存に失敗しました: {err}"),
        ));
    }

    let (url, snippet) = build_markdown_snippet(&final_name);
    Ok(UploadJsonOk {
        is_image: is_image_filename(&final_name),
        filename: final_name,
        url,
        snippet,
    })
}

/// `POST /_admin/files/upload` — Multipart 形式で受け取ったファイルを検証し、`static/data/` へ保存する。
pub async fn post_upload_file(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    multipart: Multipart,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };

    match process_upload_multipart(&state, &session, multipart, false).await {
        Ok(_) => Redirect::to("/_admin/files").into_response(),
        Err((StatusCode::FORBIDDEN, msg)) => {
            render_message_page(&state, Some(&session), StatusCode::FORBIDDEN, "CSRF エラー", &msg)
        }
        Err((status, msg)) => render_files_page(&state, &session, status, Some(&msg)),
    }
}

/// `POST /_admin/files/upload-json` — 記事編集画面からの非同期アップロード用 JSON エンドポイント。
pub async fn post_upload_file_json(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    multipart: Multipart,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(UploadJsonErr {
                    error: "管理者ログインが必要です。".to_string(),
                }),
            )
                .into_response();
        }
    };

    match process_upload_multipart(&state, &session, multipart, true).await {
        Ok(ok) => (StatusCode::OK, Json(ok)).into_response(),
        Err((status, msg)) => (status, Json(UploadJsonErr { error: msg })).into_response(),
    }
}

/// `POST /_admin/files/delete` — `static/data/` から指定ファイルを安全に削除する。
pub async fn post_delete_file(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Form(form): Form<DeleteFileForm>,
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

    let Some(safe_name) = sanitize_upload_filename(&form.filename) else {
        return render_files_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some("不正なファイル名です。"),
        );
    };

    let target = state.data_dir.join(&safe_name);
    if !target.is_file() {
        return render_files_page(
            &state,
            &session,
            StatusCode::NOT_FOUND,
            Some("削除対象のファイルが見つかりません。"),
        );
    }

    if let Err(err) = fs::remove_file(&target) {
        return render_files_page(
            &state,
            &session,
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(&format!("削除に失敗しました: {err}")),
        );
    }

    Redirect::to("/_admin/files").into_response()
}
