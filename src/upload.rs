//! 画像・添付ファイルのアップロード・一覧・削除モジュール (`static/data/` -> `/data/...`)。
//!
//! ## セキュリティ設計
//! 1. **最低限のファイル名サニタイズ**: パス区切り (`/` `\`) や `..`・先頭 `.`・制御文字・OS 予約記号を拒否し、日本語やスペース等は許可する。
//! 2. **拡張子ホワイトリスト**: `.html` / `.svg` / `.js` などブラウザでスクリプト実行可能な形式を禁止し、
//!    画像・テキスト・アーカイブ等だけに制限することで Stored XSS を防ぐ。
//! 3. **サイズ上限**: 1 ファイルあたり 10 MiB を上限にし、巨大送信によるメモリ・ディスク枯渇を防ぐ。
//! 4. **アトミック書き込み**: `write_atomic` で一時ファイル経由の安全な配置を行う。

use std::{fs, path::PathBuf, sync::Arc};

use axum::{
    extract::{Form, Multipart, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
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

fn collect_uploaded_files(data_dir: &std::path::Path) -> Vec<(String, u64)> {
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
            // スペース・括弧・日本語を含むファイル名でもリンクや Markdown 記法が壊れないようエンコードする。
            let url = format!("/data/{}", encode_url_path_segment(&name));
            let md_label = name.replace('[', "\\[").replace(']', "\\]");
            let snippet = if is_image_filename(&name) {
                format!("![{md_label}]({url})")
            } else {
                format!("[{md_label}]({url})")
            };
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

/// `GET /_admin/files` — アップロード画面・添付ファイル一覧。
pub async fn show_files(State(state): State<Arc<AppState>>, cookies: Cookies) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };
    render_files_page(&state, &session, StatusCode::OK, None)
}

/// `POST /_admin/files/upload` — Multipart 形式で受け取ったファイルを検証し、`static/data/` へ保存する。
pub async fn post_upload_file(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    mut multipart: Multipart,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };

    let mut csrf_token: Option<String> = None;
    let mut overwrite = false;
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
            "file" => {
                let raw_filename = field.file_name().unwrap_or("").to_string();
                let Ok(bytes) = field.bytes().await else {
                    return render_files_page(
                        &state,
                        &session,
                        StatusCode::BAD_REQUEST,
                        Some("ファイルデータの読み取りに失敗しました（サイズ上限超過の可能性）。"),
                    );
                };
                if bytes.len() > MAX_UPLOAD_BYTES {
                    return render_files_page(
                        &state,
                        &session,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Some("ファイルサイズが 10 MiB を超えています。"),
                    );
                }
                uploaded = Some((raw_filename, bytes.to_vec()));
            }
            _ => {}
        }
    }

    if !csrf_token
        .as_deref()
        .is_some_and(|t| verify_csrf(&session, t))
    {
        return render_message_page(
            &state,
            Some(&session),
            StatusCode::FORBIDDEN,
            "CSRF エラー",
            "不正なリクエスト（CSRF トークン不一致）です。",
        );
    }

    let Some((raw_name, data)) = uploaded else {
        return render_files_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some("ファイルが選択されていません。"),
        );
    };

    if data.is_empty() {
        return render_files_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some("空のファイルはアップロードできません。"),
        );
    }

    let Some(safe_name) = sanitize_upload_filename(&raw_name) else {
        return render_files_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some("使用できない文字を含むか、許可されていない拡張子のファイル名です。"),
        );
    };

    let target = state.data_dir.join(&safe_name);
    if target.exists() && !overwrite {
        return render_files_page(
            &state,
            &session,
            StatusCode::CONFLICT,
            Some("同名ファイルがすでに存在します。「上書きする」にチェックを入れてやり直してください。"),
        );
    }

    if let Err(err) = write_atomic(&target, &data) {
        return render_files_page(
            &state,
            &session,
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(&format!("保存に失敗しました: {err}")),
        );
    }

    Redirect::to("/_admin/files").into_response()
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
