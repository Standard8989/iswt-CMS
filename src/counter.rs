//! 自前アクセスカウンターモジュール（JSON 永続化・署名付き Cookie 重複防止・SVG 動的生成）。
//!
//! ## なぜ「リファラ」ではなく Cookie で重複カウントを防ぐのか？
//! - `<object data="/_counter/...">` や `<img>` への通信は、**初回のページ訪問時でも**
//!   ブラウザが `Referer: https://自分のサイト/...` を付けて送ってくる仕様になっている。
//! - そのため「リファラが自サイトなら弾く」方式だと 1 回も増えなくなったり、逆にブラウザ設定で
//!   Referer が消された時に毎回カウントされてしまう。
//! - そこで `SignedCookies` による `iswt_counted` Cookie（有効期限 24 時間）を使い、
//!   **初回アクセス時だけ +1 して、同一訪問者のページ遷移やリロードでは増やさない**方式をとる。

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tower_cookies::{
    Cookie, Cookies, Key,
    cookie::{SameSite, time::Duration},
};

use crate::{AppState, content::write_atomic, render::escape_html};

const COUNTER_COOKIE_NAME: &str = "iswt_counted";
const COUNTER_DEDUP_SECS: u64 = 24 * 60 * 60;
const DEFAULT_PADDING: usize = 7;
const MAX_PADDING: usize = 16;
const DEFAULT_THEME: &str = "rule34";

#[derive(Deserialize)]
pub struct CounterQuery {
    pub theme: Option<String>,
    pub padding: Option<usize>,
}

/// アクセスカウンターの永続状態（`AppState` 内で共有）。
pub struct CounterState {
    file_path: PathBuf,
    themes_dir: PathBuf,
    cookie_secure: bool,
    counts: Mutex<HashMap<String, u64>>,
}

impl CounterState {
    /// 起動時に `data/counters.json` があれば読み込む（無ければ空のマップで開始）。
    pub fn load(file_path: PathBuf, themes_dir: PathBuf, cookie_secure: bool) -> Self {
        let initial = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, u64>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            themes_dir,
            cookie_secure,
            counts: Mutex::new(initial),
        }
    }

    /// 必要ならカウントを +1 して `data/counters.json` へアトミック保存し、最新値を返す。
    pub fn get_or_increment(&self, name: &str, increment: bool) -> u64 {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if increment {
            let entry = guard.entry(name.to_string()).or_insert(0);
            *entry += 1;
            let val = *entry;
            if let Ok(json) = serde_json::to_vec_pretty(&*guard) {
                let _ = write_atomic(&self.file_path, &json);
            }
            val
        } else {
            *guard.get(name).unwrap_or(&0)
        }
    }
}

/// カウンター名・テーマ名として安全なトークンかを検査する（パストラバーサル防止）。
pub fn is_safe_counter_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && !token.starts_with('.')
        && !token.contains("..")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `GET /_counter/{name}`（`/{name}.svg` も可）— 重複防止付きで SVG カウンター画像を返す。
pub async fn serve_counter_svg(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    AxumPath(raw_name): AxumPath<String>,
    Query(query): Query<CounterQuery>,
) -> Response {
    let clean_name = raw_name.strip_suffix(".svg").unwrap_or(&raw_name);
    if !is_safe_counter_token(clean_name) {
        return (StatusCode::BAD_REQUEST, "Invalid counter name").into_response();
    }

    let theme = query
        .theme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_THEME);
    if !is_safe_counter_token(theme) {
        return (StatusCode::BAD_REQUEST, "Invalid theme name").into_response();
    }

    let padding = query.padding.unwrap_or(DEFAULT_PADDING).clamp(1, MAX_PADDING);
    let now = now_unix_secs();

    let (mut counted_names, expired_or_missing) =
        read_counted_cookie(&cookies, &state.auth.cookie_key, now);
    let already_counted = !expired_or_missing && counted_names.contains(clean_name);

    let count = state.counter.get_or_increment(clean_name, !already_counted);

    if !already_counted {
        if expired_or_missing {
            counted_names.clear();
        }
        // Cookie 肥大化を防ぐため上限を設けつつ、カウント済み名を記録する。
        if counted_names.len() >= 16 {
            counted_names.clear();
        }
        counted_names.insert(clean_name.to_string());
        write_counted_cookie(
            &cookies,
            &state.auth.cookie_key,
            state.counter.cookie_secure,
            now,
            &counted_names,
        );
    }

    let svg = render_counter_svg(&state.counter.themes_dir, theme, count, padding);
    let mut res = (StatusCode::OK, svg).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_counted_cookie(cookies: &Cookies, key: &Key, now: u64) -> (HashSet<String>, bool) {
    let Some(c) = cookies.signed(key).get(COUNTER_COOKIE_NAME) else {
        return (HashSet::new(), true);
    };
    let val = c.value();
    let Some((ts_str, names_csv)) = val.split_once(':') else {
        return (HashSet::new(), true);
    };
    let Ok(ts) = ts_str.parse::<u64>() else {
        return (HashSet::new(), true);
    };
    if now.saturating_sub(ts) >= COUNTER_DEDUP_SECS {
        return (HashSet::new(), true);
    }
    let set = names_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    (set, false)
}

fn write_counted_cookie(
    cookies: &Cookies,
    key: &Key,
    cookie_secure: bool,
    now: u64,
    names: &HashSet<String>,
) {
    let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let payload = format!("{now}:{}", sorted.join(","));

    let mut cookie = Cookie::new(COUNTER_COOKIE_NAME, payload);
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_secure(cookie_secure);
    cookie.set_max_age(Duration::seconds(COUNTER_DEDUP_SECS as i64));
    cookies.signed(key).add(cookie);
}

struct DigitAsset {
    mime: &'static str,
    width: u32,
    height: u32,
    b64: String,
}

struct ThemeAssets {
    start: Option<DigitAsset>,
    digits: Vec<DigitAsset>,
    end: Option<DigitAsset>,
}

fn load_single_asset(theme_dir: &Path, stem: &str) -> Option<DigitAsset> {
    for (ext, mime) in [("gif", "image/gif"), ("png", "image/png")] {
        let path = theme_dir.join(format!("{stem}.{ext}"));
        if let Ok(bytes) = fs::read(&path) {
            let (w, h) = parse_image_dimensions(&bytes, ext).unwrap_or((45, 100));
            return Some(DigitAsset {
                mime,
                width: w,
                height: h,
                b64: base64_encode(&bytes),
            });
        }
    }
    None
}

fn load_theme_assets(themes_dir: &Path, theme: &str) -> Option<ThemeAssets> {
    let theme_dir = themes_dir.join(theme);
    if !theme_dir.is_dir() {
        return None;
    }

    let mut digits = Vec::with_capacity(10);
    for d in 0..=9 {
        digits.push(load_single_asset(&theme_dir, &d.to_string())?);
    }
    let start = load_single_asset(&theme_dir, "_start");
    let end = load_single_asset(&theme_dir, "_end");
    Some(ThemeAssets { start, digits, end })
}

fn parse_image_dimensions(bytes: &[u8], ext: &str) -> Option<(u32, u32)> {
    match ext {
        "gif" => {
            if bytes.len() < 10 {
                return None;
            }
            if &bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a" {
                return None;
            }
            let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
            let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
            Some((w.max(1), h.max(1)))
        }
        "png" => {
            if bytes.len() < 24 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
                return None;
            }
            let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            Some((w.max(1), h.max(1)))
        }
        _ => None,
    }
}

/// 外部テーマ画像 (`static/counter/<theme>/0..9.{gif,png}` および任意の `_start`/`_end`) があれば
/// アニメーション対応 SVG を、無ければ 2000 年代風のレトロデジタル SVG カウンターを生成する。
pub fn render_counter_svg(themes_dir: &Path, theme: &str, count: u64, padding: usize) -> String {
    let text = format!("{count:0>padding$}");

    if let Some(assets) = load_theme_assets(themes_dir, theme) {
        let mut x = 0u32;
        let mut max_h = 1u32;
        let mut images = String::new();
        let mut push_asset = |asset: &DigitAsset| {
            images.push_str(&format!(
                "  <image x=\"{x}\" y=\"0\" width=\"{}\" height=\"{}\" xlink:href=\"data:{};base64,{}\" />\n",
                asset.width, asset.height, asset.mime, asset.b64
            ));
            x += asset.width;
            max_h = max_h.max(asset.height);
        };

        if let Some(ref start) = assets.start {
            push_asset(start);
        }
        for ch in text.chars() {
            let idx = ch.to_digit(10).unwrap_or(0) as usize;
            push_asset(&assets.digits[idx]);
        }
        if let Some(ref end) = assets.end {
            push_asset(end);
        }
        let total_w = x.max(1);
        return format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" width=\"{total_w}\" height=\"{max_h}\" viewBox=\"0 0 {total_w} {max_h}\">\n\
             <title>Counter: {count}</title>\n\
             {images}</svg>\n"
        );
    }

    render_retro_fallback_svg(&text)
}

fn render_retro_fallback_svg(digits: &str) -> String {
    let cell_w = 18u32;
    let h = 26u32;
    let char_count = digits.chars().count() as u32;
    let total_w = (char_count * cell_w).max(cell_w);

    let mut cells = String::new();
    for (i, ch) in digits.chars().enumerate() {
        let x = i as u32 * cell_w;
        if i > 0 {
            cells.push_str(&format!(
                "  <line x1=\"{x}\" y1=\"1\" x2=\"{x}\" y2=\"{}\" stroke=\"#336\" stroke-width=\"1\" />\n",
                h - 1
            ));
        }
        let tx = x + cell_w / 2;
        cells.push_str(&format!(
            "  <text x=\"{tx}\" y=\"19\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"17\" font-weight=\"bold\" fill=\"#7f9\">{}</text>\n",
            escape_html(&ch.to_string())
        ));
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total_w}\" height=\"{h}\" viewBox=\"0 0 {total_w} {h}\">\n\
         <title>Counter: {}</title>\n\
         <rect x=\"0.5\" y=\"0.5\" width=\"{}\" height=\"{}\" fill=\"#002\" stroke=\"#99d\" stroke-width=\"1\" />\n\
         {cells}</svg>\n",
        escape_html(digits),
        total_w - 1,
        h - 1
    )
}

/// 依存クレートを増やさず SVG の `data:...;base64,...` を生成するための軽量 Base64 エンコーダ。
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[(n >> 18) & 0x3f] as char);
        out.push(TABLE[(n >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n & 0x3f] as char
        } else {
            '='
        });
    }
    out
}
