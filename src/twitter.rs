//! Twitter (X) 日記自動収集・日次まとめ生成モジュール。
//!
//! ブラウザ拡張機能（Edge / Firefox）が X の閲覧中に受動抽出した自分のツイートを受信し、
//! `data/twitter_config.json` の設定と `data/twitter_inbox.json` の重複排除ストアを通じて管理する。
//! 設定した JST 区切り時刻（既定 `7:00`）を過ぎて確定した日次ツイートは、OpenKodo API で
//! 短いひとこと要約＋時系列ツイートログ（`content/twitter/YYYY-MM-DD.md`）として自動生成される。
//!
//! ## C++ / C# / Bevy 経験者向けメモ
//! - `std::sync::Mutex` はブロックスコープ内でロックして抜けると自動アンロックされる（C++ の `std::lock_guard` 相当）。
//! - HTTP 通信や非同期ループ（`tokio::spawn`）に跨いで保持する場合は、ロックを握ったまま `.await` しないよう
//!   必要なデータだけクローン（スナップショット取得）してからロックを解放するのが鉄則だよ。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration as StdDuration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Duration, FixedOffset, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use tower_cookies::Cookies;

use crate::{
    AppState,
    auth::{AdminSession, constant_time_eq, require_admin, verify_csrf},
    blog::{
        extract_diary_date_from_stem, extract_tags_from_markdown, format_tags_comment,
        strip_leading_h1_and_tag_comments,
    },
    content::{is_valid_diary_date, write_atomic},
    render::{LayoutPage, escape_html, extract_title, render_layout, render_message_page},
};

pub const DEFAULT_OPENKODO_BASE_URL: &str = "https://api.openkodo.dev/v1";
pub const DEFAULT_OPENKODO_MODEL: &str = "deepseek-v4.1-flash-1214";
pub const DEFAULT_CUTOFF_HOUR: u8 = 7;
pub const DEFAULT_OPENKODO_CONCURRENCY: usize = 3;
pub const MAX_OPENKODO_CONCURRENCY: usize = 5;

const RETRY_COOLDOWN_SECS: i64 = 1800;
const SCHEDULER_POLL_SECS: u64 = 300;
const MAX_TWEET_TEXT_CHARS: usize = 4000;
const MAX_QUOTED_TEXT_CHARS: usize = 1000;

/// 日本標準時 (JST = UTC+9) の固定オフセットを返す。
pub fn jst_offset() -> FixedOffset {
    FixedOffset::east_opt(9 * 3600).expect("valid JST +09:00 offset")
}

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn is_valid_handle_chars(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 30
        && handle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// カンマ・読点・改行・空白区切りのハンドル入力を正規化（`@` 除去・重複排除）する。
pub fn parse_handles_input(raw: &str) -> Vec<String> {
    let items: Vec<String> = raw
        .split([',', '、', '\n', '\r', ' ', '\t'])
        .map(ToString::to_string)
        .collect();
    normalize_handles(&items)
}

/// ハンドル一覧から `@` を取り除き、不正文字を弾き、大文字・小文字無視で重複除去する。
pub fn normalize_handles(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let cleaned = item.trim().trim_start_matches('@');
        if !is_valid_handle_chars(cleaned) {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        if seen.insert(lower) {
            out.push(cleaned.to_string());
        }
    }
    out
}

/// 環境変数から読み込む秘密鍵や外部エンドポイント設定（ファイルには永続化しない）。
#[derive(Clone, Debug)]
pub struct TwitterRuntimeEnv {
    pub api_token: Option<String>,
    pub openkodo_api_key: Option<String>,
    pub openkodo_base_url: String,
    pub default_openkodo_model: String,
    pub default_handles: Vec<String>,
    pub openkodo_max_concurrency: usize,
}

impl TwitterRuntimeEnv {
    pub fn load_from_env() -> Self {
        let api_token = std::env::var("ISWT_API_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let openkodo_api_key = std::env::var("OPENKODO_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let openkodo_base_url = std::env::var("OPENKODO_BASE_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_OPENKODO_BASE_URL.to_string());

        let default_openkodo_model = std::env::var("OPENKODO_MODEL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_OPENKODO_MODEL.to_string());

        let default_handles = std::env::var("ISWT_TWITTER_HANDLES")
            .ok()
            .map(|v| parse_handles_input(&v))
            .unwrap_or_default();

        // OpenKodo 側のプラン上限（5 並列）を超えないよう 1..=5 の範囲に必ず制限する。
        let openkodo_max_concurrency = std::env::var("OPENKODO_MAX_CONCURRENCY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, MAX_OPENKODO_CONCURRENCY))
            .unwrap_or(DEFAULT_OPENKODO_CONCURRENCY);

        Self {
            api_token,
            openkodo_api_key,
            openkodo_base_url,
            default_openkodo_model,
            default_handles,
            openkodo_max_concurrency,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwitterJobState {
    Queued,
    Running,
}

/// OpenKodo 呼び出しの同時実行数を上限内（既定 3・最大 5）に抑えつつ、
/// 管理画面から連続で押されてもブラウザをフリーズさせず非同期処理するキュー。
pub struct TwitterJobQueue {
    pub(crate) semaphore: Arc<tokio::sync::Semaphore>,
    max_concurrency: usize,
    client: reqwest::Client,
    active: std::sync::Mutex<BTreeMap<String, (TwitterJobState, u64)>>,
    cancel_tx: tokio::sync::watch::Sender<u64>,
}

impl TwitterJobQueue {
    pub fn new(max_concurrency: usize) -> Self {
        let clamped = max_concurrency.clamp(1, MAX_OPENKODO_CONCURRENCY);
        let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(0u64);
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(clamped)),
            max_concurrency: clamped,
            client: reqwest::Client::new(),
            active: std::sync::Mutex::new(BTreeMap::new()),
            cancel_tx,
        }
    }

    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn current_epoch(&self) -> u64 {
        *self.cancel_tx.borrow()
    }

    pub fn subscribe_cancel(&self) -> tokio::sync::watch::Receiver<u64> {
        self.cancel_tx.subscribe()
    }

    pub fn snapshot_active(&self) -> BTreeMap<String, TwitterJobState> {
        self.active
            .lock()
            .expect("twitter_jobs active mutex poisoned")
            .iter()
            .map(|(k, (st, _))| (k.clone(), *st))
            .collect()
    }

    /// 待機中・実行中の全ジョブを即座にキャンセルし、解除した件数を返す。
    /// 世代番号 (`epoch`) を進めることで、キャンセル直後に再投入した同日ジョブを古いタスクが消さないようにする。
    pub fn cancel_all(&self) -> usize {
        let mut guard = self
            .active
            .lock()
            .expect("twitter_jobs active mutex poisoned");
        let next = self.cancel_tx.borrow().wrapping_add(1);
        let _ = self.cancel_tx.send(next);
        let cleared = guard.len();
        guard.clear();
        cleared
    }

    fn try_claim(&self, day: &str, initial_state: TwitterJobState) -> Option<u64> {
        let mut guard = self
            .active
            .lock()
            .expect("twitter_jobs active mutex poisoned");
        if guard.contains_key(day) {
            return None;
        }
        let epoch = *self.cancel_tx.borrow();
        guard.insert(day.to_string(), (initial_state, epoch));
        Some(epoch)
    }

    fn set_state(&self, day: &str, epoch: u64, next_state: TwitterJobState) {
        let mut guard = self
            .active
            .lock()
            .expect("twitter_jobs active mutex poisoned");
        if let Some(entry) = guard.get_mut(day)
            && entry.1 == epoch
        {
            entry.0 = next_state;
        }
    }

    fn release(&self, day: &str, epoch: u64) {
        let mut guard = self
            .active
            .lock()
            .expect("twitter_jobs active mutex poisoned");
        if guard.get(day).is_some_and(|entry| entry.1 == epoch) {
            guard.remove(day);
        }
    }
}

/// Drop 時（パニックや早期リターン時を含む）に必ず `active` から同一世代の対象日を取り除く RAII ガード。
struct JobActiveGuard {
    state: Arc<AppState>,
    day: String,
    epoch: u64,
}

impl Drop for JobActiveGuard {
    fn drop(&mut self) {
        self.state.twitter_jobs.release(&self.day, self.epoch);
    }
}

/// VPS 側（`data/twitter_config.json` + `/_admin/twitter`）で一元管理する収集・生成設定。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TwitterConfig {
    pub enabled: bool,
    pub handles: Vec<String>,
    pub include_replies: bool,
    pub include_retweets: bool,
    pub include_quotes: bool,
    pub cutoff_hour: u8,
    pub openkodo_model: String,
    pub extra_prompt: String,
    /// 日記生成時に `MEMORY_UPDATE:` から非公開の共有メモリを自動追記するか。
    pub memory_auto_update: bool,
}

impl Default for TwitterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            handles: Vec::new(),
            include_replies: false,
            include_retweets: false,
            include_quotes: true,
            cutoff_hour: DEFAULT_CUTOFF_HOUR,
            openkodo_model: DEFAULT_OPENKODO_MODEL.to_string(),
            extra_prompt: String::new(),
            memory_auto_update: true,
        }
    }
}

const MAX_MEMORY_CHARS: usize = 3000;
const TAG_BACKFILL_JOB_KEY: &str = "__tag_backfill__";
const MEMORY_INIT_JOB_KEY: &str = "__memory_init__";

/// 非公開の共有メモリ（ChatGPT のメモリ機能相当）。`data/twitter_memory.json` に保存し公開しない。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TwitterMemoryData {
    pub content: String,
    pub updated_at: Option<String>,
    pub source_note: Option<String>,
}

pub struct TwitterMemoryState {
    file_path: PathBuf,
    inner: std::sync::Mutex<TwitterMemoryData>,
}

impl TwitterMemoryState {
    pub fn load(file_path: PathBuf) -> Self {
        let data = fs::read_to_string(&file_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TwitterMemoryData>(&raw).ok())
            .unwrap_or_default();
        Self {
            file_path,
            inner: std::sync::Mutex::new(data),
        }
    }

    pub fn get(&self) -> TwitterMemoryData {
        self.inner.lock().expect("twitter_memory mutex poisoned").clone()
    }

    pub fn save(&self, raw_content: &str, source_note: Option<String>) -> std::io::Result<TwitterMemoryData> {
        let content = truncate_chars(&raw_content.replace("\r\n", "\n"), MAX_MEMORY_CHARS);
        let mut guard = self.inner.lock().expect("twitter_memory mutex poisoned");
        guard.content = content;
        guard.updated_at = Some(Utc::now().with_timezone(&jst_offset()).to_rfc3339());
        guard.source_note = source_note;
        self.persist_locked(&guard)?;
        Ok(guard.clone())
    }

    /// 日記生成から抽出された新しい恒久的メモ (`MEMORY_UPDATE:`) を重複なく追記し、上限内に収める。
    pub fn apply_update(&self, update_text: &str, source_note: &str) -> std::io::Result<bool> {
        let incoming_lines: Vec<String> = update_text
            .replace("\r\n", "\n")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !is_empty_memory_marker(l))
            .map(|l| {
                let body = l
                    .trim_start_matches(['-', '・', '*', '•'])
                    .trim();
                format!("- {body}")
            })
            .filter(|l| l.len() > 2)
            .collect();
        if incoming_lines.is_empty() {
            return Ok(false);
        }

        let mut guard = self.inner.lock().expect("twitter_memory mutex poisoned");
        let mut existing: Vec<String> = guard
            .content
            .replace("\r\n", "\n")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();

        let mut changed = false;
        for line in incoming_lines {
            let norm = line.to_lowercase();
            if existing.iter().any(|e| e.to_lowercase() == norm) {
                continue;
            }
            existing.push(line);
            changed = true;
        }
        if !changed {
            return Ok(false);
        }

        while existing.join("\n").chars().count() > MAX_MEMORY_CHARS && existing.len() > 1 {
            existing.remove(0);
        }
        guard.content = truncate_chars(&existing.join("\n"), MAX_MEMORY_CHARS);
        guard.updated_at = Some(Utc::now().with_timezone(&jst_offset()).to_rfc3339());
        guard.source_note = Some(source_note.to_string());
        self.persist_locked(&guard)?;
        Ok(true)
    }

    fn persist_locked(&self, data: &TwitterMemoryData) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.file_path, &json)
    }
}

fn is_empty_memory_marker(raw: &str) -> bool {
    let t = raw
        .trim()
        .trim_matches(|c| matches!(c, '「' | '」' | '。' | '.'))
        .to_ascii_lowercase();
    matches!(t.as_str(), "" | "なし" | "無し" | "特になし" | "変更なし" | "none" | "n/a" | "-")
}

fn is_framing_artifact_tag(tag: &str) -> bool {
    matches!(
        tag,
        "日常" | "日記" | "雑談" | "つぶやき" | "兄妹" | "兄弟" | "妹" | "観察日記"
    )
}

/// AI 出力または補完応答から 1〜4 個の安全な日本語タグを取り出す。
pub fn sanitize_ai_tags(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for part in raw.split([',', '、', '，', '|', '／', '/']) {
        let cleaned = part
            .trim()
            .trim_start_matches('#')
            .trim_matches(|c| matches!(c, '「' | '」' | '『' | '』' | '"' | '\'' | '`' | '[' | ']'))
            .replace("<!--", "")
            .replace("-->", "")
            .replace(['\r', '\n', '\t', '<', '>', '{', '}'], "")
            .trim()
            .to_string();
        if cleaned.is_empty()
            || cleaned.eq_ignore_ascii_case("twitter-diary")
            || is_empty_memory_marker(&cleaned)
            || is_framing_artifact_tag(&cleaned)
        {
            continue;
        }
        let tag = truncate_chars(&cleaned, 20);
        let key = tag.to_lowercase();
        if seen.insert(key) {
            out.push(tag);
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

fn extract_ignored_tag_keys_from_markdown(
    markdown: &str,
    configured_handles: &[String],
) -> HashSet<String> {
    let mut ignore: HashSet<String> = configured_handles
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    ignore.insert("twitter-diary".to_string());
    for line in markdown.lines() {
        if let Some(pos) = line.find("`@") {
            let rest = &line[pos + 2..];
            if let Some(end) = rest.find('`') {
                let h = rest[..end].trim();
                if is_valid_handle_chars(h) {
                    ignore.insert(h.to_ascii_lowercase());
                }
            }
        }
    }
    ignore
}

/// ツイートログ本文に含まれる `@handle` を補助抽出して、既存タグに AI タグがあるか判定する。
pub fn diary_needs_ai_tags(markdown: &str, configured_handles: &[String]) -> bool {
    let tags = extract_tags_from_markdown(markdown);
    let ignore = extract_ignored_tag_keys_from_markdown(markdown, configured_handles);
    !tags.iter().any(|t| !ignore.contains(&t.to_lowercase()))
}

const MAX_EXISTING_TAGS_PROMPT: usize = 80;

fn collect_twitter_tag_counts_map(
    content_dir: &Path,
    configured_handles: &[String],
) -> HashMap<String, (String, usize)> {
    let mut counts: HashMap<String, (String, usize)> = HashMap::new();
    let twitter_dir = content_dir.join("twitter");
    let Ok(entries) = fs::read_dir(&twitter_dir) else {
        return counts;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_diary_date(stem) {
            continue;
        }
        let Ok(md) = fs::read_to_string(&path) else {
            continue;
        };
        let ignore = extract_ignored_tag_keys_from_markdown(&md, configured_handles);
        for tag in extract_tags_from_markdown(&md) {
            let key = tag.to_lowercase();
            if ignore.contains(&key) {
                continue;
            }
            counts
                .entry(key)
                .and_modify(|(_, c)| *c += 1)
                .or_insert_with(|| (tag, 1));
        }
    }
    counts
}

/// 頻度バイアスを避けるため、上位 N 個の語彙を選んだ上で **件数を隠して五十音／辞書順** に並べて渡す。
fn format_existing_tags_prompt_list(counts: &HashMap<String, (String, usize)>) -> String {
    if counts.is_empty() {
        return String::new();
    }
    let mut list: Vec<(&str, usize)> = counts
        .values()
        .map(|(name, cnt)| (name.as_str(), *cnt))
        .collect();
    list.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    let mut selected: Vec<&str> = list
        .into_iter()
        .take(MAX_EXISTING_TAGS_PROMPT)
        .map(|(name, _)| name)
        .collect();
    selected.sort_by_key(|a| a.to_lowercase());
    selected.join(", ")
}

fn record_tags_into_counts(counts: &mut HashMap<String, (String, usize)>, tags: &[String]) {
    for tag in tags {
        let key = tag.to_lowercase();
        counts
            .entry(key)
            .and_modify(|(_, c)| *c += 1)
            .or_insert_with(|| (tag.clone(), 1));
    }
}

/// 既存 Twitter 日記の `<!-- tags: ... -->` 行へ AI タグをマージする（アカウント名タグは除去し、本文・ログは触らない）。
pub fn merge_tags_into_diary_markdown(
    markdown: &str,
    configured_handles: &[String],
    new_tags: &[String],
) -> String {
    let ignore = extract_ignored_tag_keys_from_markdown(markdown, configured_handles);
    let mut merged = vec!["twitter-diary".to_string()];
    for tag in extract_tags_from_markdown(markdown) {
        let key = tag.to_lowercase();
        if key != "twitter-diary"
            && !ignore.contains(&key)
            && !merged.iter().any(|existing| existing.eq_ignore_ascii_case(&tag))
        {
            merged.push(tag);
        }
    }
    for t in new_tags {
        if !merged.iter().any(|existing| existing.eq_ignore_ascii_case(t)) {
            merged.push(t.clone());
        }
    }
    write_tags_line_to_markdown(markdown, &merged)
}

/// 既存 Twitter 日記の AI タグ部分を新しいタグ一覧で丸ごと置き換える（`twitter-diary` のみ維持しアカウント名タグは除去）。
pub fn replace_ai_tags_in_diary_markdown(
    markdown: &str,
    new_tags: &[String],
) -> String {
    let mut merged = vec!["twitter-diary".to_string()];
    for t in new_tags {
        if !merged.iter().any(|existing| existing.eq_ignore_ascii_case(t)) {
            merged.push(t.clone());
        }
    }
    write_tags_line_to_markdown(markdown, &merged)
}

fn write_tags_line_to_markdown(markdown: &str, merged: &[String]) -> String {
    let tag_line = format_tags_comment(merged);

    let normalized = markdown.replace("\r\n", "\n");
    let mut replaced = false;
    let mut out_lines = Vec::new();
    for line in normalized.lines() {
        let trimmed = line.trim();
        let is_tag_comment = trimmed
            .strip_prefix("<!--")
            .and_then(|s| s.strip_suffix("-->"))
            .map(str::trim)
            .is_some_and(|inner| inner.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("tags:")));
        if is_tag_comment && !replaced {
            out_lines.push(tag_line.clone());
            replaced = true;
        } else {
            out_lines.push(line.to_string());
        }
    }
    if !replaced {
        if !out_lines.is_empty() && out_lines[0].starts_with('#') {
            out_lines.insert(1, tag_line);
        } else {
            out_lines.insert(0, tag_line);
        }
    }
    let mut result = out_lines.join("\n");
    if normalized.ends_with('\n') {
        result.push('\n');
    }
    result
}

impl TwitterConfig {
    pub fn sanitize(&mut self, fallback_model: &str) {
        self.handles = normalize_handles(&self.handles);
        self.cutoff_hour = self.cutoff_hour.min(23);
        let model = self.openkodo_model.trim();
        if model.is_empty() {
            self.openkodo_model = fallback_model.to_string();
        } else {
            self.openkodo_model = model.to_string();
        }
        self.extra_prompt = self.extra_prompt.trim().to_string();
    }

    pub fn allows_handle(&self, handle: &str) -> bool {
        let needle = handle.trim().trim_start_matches('@');
        self.handles.iter().any(|h| h.eq_ignore_ascii_case(needle))
    }
}

pub struct TwitterConfigState {
    file_path: PathBuf,
    fallback_model: String,
    inner: std::sync::Mutex<TwitterConfig>,
}

impl TwitterConfigState {
    pub fn load(file_path: PathBuf, env: &TwitterRuntimeEnv) -> Self {
        let mut cfg = TwitterConfig {
            handles: env.default_handles.clone(),
            openkodo_model: env.default_openkodo_model.clone(),
            ..TwitterConfig::default()
        };

        if let Ok(raw) = fs::read_to_string(&file_path)
            && let Ok(parsed) = serde_json::from_str::<TwitterConfig>(&raw)
        {
            cfg = parsed;
        }
        cfg.sanitize(&env.default_openkodo_model);

        Self {
            file_path,
            fallback_model: env.default_openkodo_model.clone(),
            inner: std::sync::Mutex::new(cfg),
        }
    }

    pub fn get(&self) -> TwitterConfig {
        self.inner
            .lock()
            .expect("twitter_config mutex poisoned")
            .clone()
    }

    pub fn save(&self, mut next: TwitterConfig) -> std::io::Result<()> {
        next.sanitize(&self.fallback_model);
        let json = serde_json::to_vec_pretty(&next)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut guard = self.inner.lock().expect("twitter_config mutex poisoned");
        write_atomic(&self.file_path, &json)?;
        *guard = next;
        Ok(())
    }
}

/// サーバー側へ保存する 1 件のツイート。
/// 画像 URL (`media_urls`) は OpenKodo AI 要約への視覚入力にのみ使い、公開 Markdown には直リンク出力しない。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TweetItem {
    pub id: String,
    pub handle: String,
    pub text: String,
    pub created_at: String,
    pub url: String,
    #[serde(default)]
    pub is_reply: bool,
    #[serde(default)]
    pub is_retweet: bool,
    #[serde(default)]
    pub is_quote: bool,
    #[serde(default)]
    pub quoted_author: Option<String>,
    #[serde(default)]
    pub quoted_text: Option<String>,
    #[serde(default)]
    pub quoted_url: Option<String>,
    #[serde(default)]
    pub media_urls: Vec<String>,
    #[serde(default)]
    pub source_browser: Option<String>,
    #[serde(default)]
    pub ingested_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SummarizedDayInfo {
    pub generated_at: String,
    pub tweet_count: usize,
    pub model: String,
    pub slug: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TwitterInboxData {
    pub tweets: Vec<TweetItem>,
    pub summarized_days: BTreeMap<String, SummarizedDayInfo>,
    pub last_error: Option<String>,
    pub last_attempt_unix: Option<i64>,
}

pub struct TwitterInboxState {
    file_path: PathBuf,
    inner: std::sync::Mutex<TwitterInboxData>,
}

impl TwitterInboxState {
    pub fn load(file_path: PathBuf) -> Self {
        let data = fs::read_to_string(&file_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TwitterInboxData>(&raw).ok())
            .unwrap_or_default();
        Self {
            file_path,
            inner: std::sync::Mutex::new(data),
        }
    }

    pub fn snapshot(&self) -> TwitterInboxData {
        self.inner
            .lock()
            .expect("twitter_inbox mutex poisoned")
            .clone()
    }

    /// 受信済みツイートを ID 重複排除しながら追記し、永続化する。
    /// 既に保存済みのツイートに画像 URL が未設定で、後から届いた場合にのみ `media_urls` を補完する。
    pub fn ingest_items(&self, incoming: Vec<TweetItem>) -> std::io::Result<(usize, usize)> {
        let mut guard = self.inner.lock().expect("twitter_inbox mutex poisoned");
        let mut id_to_idx: HashMap<String, usize> = guard
            .tweets
            .iter()
            .enumerate()
            .map(|(idx, t)| (t.id.clone(), idx))
            .collect();
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        let mut dirty = false;

        for item in incoming {
            if let Some(&idx) = id_to_idx.get(&item.id) {
                if guard.tweets[idx].media_urls.is_empty() && !item.media_urls.is_empty() {
                    guard.tweets[idx].media_urls = item.media_urls;
                    dirty = true;
                }
                duplicates += 1;
                continue;
            }
            let next_idx = guard.tweets.len();
            id_to_idx.insert(item.id.clone(), next_idx);
            guard.tweets.push(item);
            accepted += 1;
            dirty = true;
        }

        if dirty {
            guard
                .tweets
                .sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
            let json = serde_json::to_vec_pretty(&*guard)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            write_atomic(&self.file_path, &json)?;
        }

        Ok((accepted, duplicates))
    }

    pub fn mark_day_summarized(
        &self,
        day: &str,
        info: SummarizedDayInfo,
    ) -> std::io::Result<()> {
        let mut guard = self.inner.lock().expect("twitter_inbox mutex poisoned");
        guard.summarized_days.insert(day.to_string(), info);
        guard.last_error = None;
        guard.last_attempt_unix = Some(unix_now_i64());
        let json = serde_json::to_vec_pretty(&*guard)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.file_path, &json)
    }

    pub fn record_error(&self, message: String) {
        let mut guard = self.inner.lock().expect("twitter_inbox mutex poisoned");
        guard.last_error = Some(message);
        guard.last_attempt_unix = Some(unix_now_i64());
        if let Ok(json) = serde_json::to_vec_pretty(&*guard) {
            let _ = write_atomic(&self.file_path, &json);
        }
    }
}

/// ツイート時刻（UTC や任意のタイムゾーン付き RFC3339）を JST の「Twitter 日記日付」へ変換する。
///
/// 例: `cutoff_hour = 7` のとき、`2026-12-25 06:59:59+09:00` は `-7h` されて `2026-12-24`、
/// `2026-12-25 07:00:00+09:00` は `2026-12-25` になる。
pub fn twitter_day_for_timestamp(dt: DateTime<FixedOffset>, cutoff_hour: u8) -> NaiveDate {
    let jst = dt.with_timezone(&jst_offset());
    let shifted = jst - Duration::hours(i64::from(cutoff_hour.min(23)));
    shifted.date_naive()
}

pub fn current_twitter_day(now_utc: DateTime<Utc>, cutoff_hour: u8) -> NaiveDate {
    twitter_day_for_timestamp(now_utc.with_timezone(&jst_offset()), cutoff_hour)
}

pub fn day_window_label(day: NaiveDate, cutoff_hour: u8) -> String {
    let hour = u32::from(cutoff_hour.min(23));
    let start = day
        .and_hms_opt(hour, 0, 0)
        .expect("valid start hour");
    let end = start + Duration::days(1) - Duration::minutes(1);
    format!(
        "{} 〜 {} JST",
        start.format("%Y-%m-%d %H:%M"),
        end.format("%m-%d %H:%M")
    )
}

/// 受信済みツイートを指定日のグループ (`"YYYY-MM-DD"` -> `Vec<TweetItem>`) にまとめる。
pub fn group_tweets_by_day(
    tweets: &[TweetItem],
    cutoff_hour: u8,
) -> BTreeMap<String, Vec<TweetItem>> {
    let mut map: BTreeMap<String, Vec<TweetItem>> = BTreeMap::new();
    for t in tweets {
        let Ok(parsed) = DateTime::parse_from_rfc3339(&t.created_at) else {
            continue;
        };
        let day = twitter_day_for_timestamp(parsed, cutoff_hour)
            .format("%Y-%m-%d")
            .to_string();
        map.entry(day).or_default().push(t.clone());
    }
    for items in map.values_mut() {
        items.sort_by(|a, b| {
            let da = DateTime::parse_from_rfc3339(&a.created_at).ok();
            let db = DateTime::parse_from_rfc3339(&b.created_at).ok();
            da.cmp(&db).then_with(|| a.id.cmp(&b.id))
        });
    }
    map
}

/// 全ツイートが `tweets.js` アーカイブ取り込み由来 (`source_browser == "archive"`) の日か判定する。
/// アーカイブのみで構成される過去日は、意図しない大量 API 課金を防ぐため自動スケジューラの対象外にする。
pub fn is_archive_only_day(items: &[TweetItem]) -> bool {
    !items.is_empty()
        && items
            .iter()
            .all(|t| t.source_browser.as_deref() == Some("archive"))
}

/// 現在の時刻・区切り時刻において、締切を過ぎていてまだ最新件数で要約されていない日の一覧（昇順）を返す。
/// アーカイブ取り込みのみの日は自動スケジューラから除外する（手動・期間指定生成からのみ実行）。
pub fn find_due_unsummarized_days(
    inbox: &TwitterInboxData,
    cutoff_hour: u8,
    now_utc: DateTime<Utc>,
) -> Vec<String> {
    let active_day = current_twitter_day(now_utc, cutoff_hour);
    let grouped = group_tweets_by_day(&inbox.tweets, cutoff_hour);
    let mut due = Vec::new();

    for (day_str, items) in grouped {
        if items.is_empty() || is_archive_only_day(&items) {
            continue;
        }
        let Ok(day) = NaiveDate::parse_from_str(&day_str, "%Y-%m-%d") else {
            continue;
        };
        // まだ締切時刻を過ぎていない当日はスキップする
        if day >= active_day {
            continue;
        }
        let already_up_to_date = inbox
            .summarized_days
            .get(&day_str)
            .is_some_and(|info| info.tweet_count == items.len());
        if !already_up_to_date {
            due.push(day_str);
        }
    }
    due
}

/// -------------------------------------------------------------------------
/// ブラウザ拡張向け JSON API (`/_api/twitter/config`, `/_api/twitter/ingest`)
/// -------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ExtensionConfigResponse {
    pub enabled: bool,
    pub handles: Vec<String>,
    pub include_replies: bool,
    pub include_retweets: bool,
    pub include_quotes: bool,
    pub include_media: bool,
    pub cutoff_hour: u8,
}

/// 拡張機能 v1 汎用ペイロードの後方互換（`schema_version`, `source`, `collected_at`,
/// `display_name`, `external_links` などの未知フィールドは安全に受け流す）を保った受信リクエスト。
#[derive(Deserialize)]
pub struct IngestRequest {
    pub browser: Option<String>,
    pub tweets: Vec<IncomingTweet>,
}

#[derive(Deserialize)]
pub struct IncomingTweet {
    pub id: String,
    pub handle: String,
    pub text: String,
    pub created_at: String,
    pub url: Option<String>,
    #[serde(default)]
    pub is_reply: bool,
    #[serde(default)]
    pub is_retweet: bool,
    #[serde(default)]
    pub is_quote: bool,
    pub quoted_author: Option<String>,
    pub quoted_text: Option<String>,
    pub quoted_url: Option<String>,
    #[serde(default)]
    pub media_urls: Vec<String>,
}

#[derive(Serialize)]
pub struct IngestResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub disabled: bool,
}

fn api_cors_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
}

fn json_api_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let mut resp = (status, Json(value)).into_response();
    api_cors_headers(&mut resp);
    resp
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    json_api_response(status, &serde_json::json!({ "error": message }))
}

/// `OPTIONS /_api/twitter/*` — Edge / Firefox 拡張機能の CORS プリフライト応答。
pub async fn options_api_cors() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    api_cors_headers(&mut resp);
    resp
}

fn verify_bearer_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str)> {
    let Some(ref expected) = state.twitter_env.api_token else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "ISWT_API_TOKEN is not configured on the server",
        ));
    };

    let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing Authorization Bearer token",
        ));
    };

    let Some(token) = auth_val.strip_prefix("Bearer ").map(str::trim) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Authorization header must use Bearer scheme",
        ));
    };

    if !constant_time_eq(expected.as_bytes(), token.as_bytes()) {
        return Err((StatusCode::UNAUTHORIZED, "Invalid API token"));
    }

    Ok(())
}

/// `GET /_api/twitter/config` — 拡張機能が VPS 側のフィルタ・ハンドル設定を取得する。
pub async fn api_get_twitter_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) = verify_bearer_token(&state, &headers) {
        return json_error_response(status, msg);
    }

    let cfg = state.twitter_config.get();
    let payload = ExtensionConfigResponse {
        enabled: cfg.enabled,
        handles: cfg.handles,
        include_replies: cfg.include_replies,
        include_retweets: cfg.include_retweets,
        include_quotes: cfg.include_quotes,
        include_media: true,
        cutoff_hour: cfg.cutoff_hour,
    };
    json_api_response(StatusCode::OK, &payload)
}

fn sanitize_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        return Some(trimmed.to_string());
    }
    None
}

fn sanitize_https_media_urls(raw_urls: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_urls {
        let trimmed = raw.trim();
        if !trimmed.starts_with("https://") || trimmed.len() > 1024 {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn validate_incoming_tweet(
    raw: IncomingTweet,
    cfg: &TwitterConfig,
    browser: Option<&str>,
    now_iso: &str,
) -> Option<TweetItem> {
    let id = raw.id.trim();
    if id.is_empty() || id.len() > 32 || !id.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    let handle = raw.handle.trim().trim_start_matches('@');
    if !is_valid_handle_chars(handle) || !cfg.allows_handle(handle) {
        return None;
    }

    if raw.is_retweet && !cfg.include_retweets {
        return None;
    }
    if raw.is_reply && !cfg.include_replies {
        return None;
    }

    let parsed_dt = DateTime::parse_from_rfc3339(raw.created_at.trim()).ok()?;
    let created_at = parsed_dt.to_rfc3339();

    let text = truncate_chars(&raw.text, MAX_TWEET_TEXT_CHARS);

    let (is_quote, quoted_author, quoted_text, quoted_url) = if cfg.include_quotes && raw.is_quote {
        let qa = raw
            .quoted_author
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_chars(s, 60));
        let qt = raw
            .quoted_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_chars(s, MAX_QUOTED_TEXT_CHARS));
        let qu = raw.quoted_url.as_deref().and_then(sanitize_http_url);
        if qa.is_some() || qt.is_some() || qu.is_some() {
            (true, qa, qt, qu)
        } else {
            (false, None, None, None)
        }
    } else {
        (false, None, None, None)
    };

    let media_urls = sanitize_https_media_urls(raw.media_urls);

    if text.is_empty() && !is_quote && media_urls.is_empty() {
        return None;
    }

    let url = raw
        .url
        .as_deref()
        .and_then(sanitize_http_url)
        .unwrap_or_else(|| format!("https://x.com/{handle}/status/{id}"));

    let source_browser = browser
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(|b| truncate_chars(b, 24));

    Some(TweetItem {
        id: id.to_string(),
        handle: handle.to_string(),
        text,
        created_at,
        url,
        is_reply: raw.is_reply,
        is_retweet: raw.is_retweet,
        is_quote,
        quoted_author,
        quoted_text,
        quoted_url,
        media_urls,
        source_browser,
        ingested_at: now_iso.to_string(),
    })
}

/// `POST /_api/twitter/ingest` — 拡張機能から送られたツイートを厳密フィルタ＋重複排除して保存する。
pub async fn api_post_twitter_ingest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<IngestRequest>,
) -> Response {
    if let Err((status, msg)) = verify_bearer_token(&state, &headers) {
        return json_error_response(status, msg);
    }

    let cfg = state.twitter_config.get();
    if !cfg.enabled {
        return json_api_response(
            StatusCode::OK,
            &IngestResponse {
                accepted: 0,
                duplicates: 0,
                rejected: payload.tweets.len(),
                disabled: true,
            },
        );
    }

    let now_iso = Utc::now().with_timezone(&jst_offset()).to_rfc3339();
    let browser = payload.browser.as_deref();
    let mut valid = Vec::new();
    let mut rejected = 0usize;

    for raw in payload.tweets.into_iter().take(200) {
        if let Some(item) = validate_incoming_tweet(raw, &cfg, browser, &now_iso) {
            valid.push(item);
        } else {
            rejected += 1;
        }
    }

    match state.twitter_inbox.ingest_items(valid) {
        Ok((accepted, duplicates)) => json_api_response(
            StatusCode::OK,
            &IngestResponse {
                accepted,
                duplicates,
                rejected,
                disabled: false,
            },
        ),
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to persist tweets: {err}"),
        ),
    }
}

// -------------------------------------------------------------------------
// OpenKodo 要約・Markdown 日記記事生成（方式②：ログ＋短い要約）
// -------------------------------------------------------------------------

/// OpenKodo の推論系モデル (`glm-5.3`, `deepseek-v4-pro-0813` 等) は
/// `reasoning_tokens + content` の合計で `max_tokens` を消費するため、
/// 4096 だと思考だけで枠を使い切り `content` が空 (`""` / キー省略) で返ることがある。
/// OpenKodo のテキスト系モデルは最低でも 65,536 completion tokens まで対応しているため十分な余裕を確保する。
const OPENKODO_PRIMARY_MAX_TOKENS: u32 = 24_576;
const OPENKODO_FALLBACK_MAX_TOKENS: u32 = 32_768;
const OPENKODO_HTTP_TIMEOUT_SECS: u64 = 180;

#[derive(Deserialize)]
struct OpenKodoChatResponse {
    choices: Option<Vec<OpenKodoChoice>>,
    error: Option<serde_json::Value>,
    usage: Option<OpenKodoUsage>,
}

#[derive(Deserialize)]
struct OpenKodoUsage {
    completion_tokens: Option<u64>,
    completion_tokens_details: Option<OpenKodoCompletionTokensDetails>,
}

#[derive(Deserialize)]
struct OpenKodoCompletionTokensDetails {
    reasoning_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct OpenKodoChoice {
    message: Option<OpenKodoMessage>,
    finish_reason: Option<String>,
    response_error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct OpenKodoMessage {
    content: Option<serde_json::Value>,
    reasoning_content: Option<serde_json::Value>,
    reasoning: Option<serde_json::Value>,
}

fn extract_openkodo_content(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => {
            if s.trim().is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        serde_json::Value::Array(arr) => {
            let mut joined = String::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    joined.push_str(s);
                    continue;
                }
                let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(kind, "thinking" | "reasoning") {
                    continue;
                }
                if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                    joined.push_str(t);
                } else if let Some(t) = item
                    .get("text")
                    .and_then(|v| v.get("value"))
                    .and_then(|v| v.as_str())
                {
                    joined.push_str(t);
                } else if let Some(t) = item.get("content").and_then(|v| v.as_str()) {
                    joined.push_str(t);
                }
            }
            if joined.trim().is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        _ => None,
    }
}

fn value_text_char_len(value: Option<&serde_json::Value>) -> usize {
    match value {
        Some(serde_json::Value::String(s)) => s.chars().count(),
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str()).map(|s| s.chars().count()).sum(),
        _ => 0,
    }
}

/// 一部の推論モデルが `content` 先頭に `<think>...</think>` を混ぜた場合に除去する。
fn strip_think_blocks(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<think>") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + "<think>".len()..];
        if let Some(end) = after_open.find("</think>") {
            rest = &after_open[end + "</think>".len()..];
        } else {
            // 閉じタグが無い途中切れブロックの場合は残りをそのまま捨てないよう終了
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn format_tweet_hhmm_jst(created_at: &str) -> String {
    DateTime::parse_from_rfc3339(created_at)
        .map(|dt| dt.with_timezone(&jst_offset()).format("%H:%M").to_string())
        .unwrap_or_else(|_| "--:--".to_string())
}

/// ツイート本文中の HTML・CMS ウィジェット記法 (`{{...}}`) を無害化しつつ 1 行ずつ整える。
fn escape_tweet_text_for_markdown(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace("{{", "&#123;&#123;")
        .replace("}}", "&#125;&#125;")
}

/// OpenKodo が返した要約文から不意の先頭見出し (`#`) やウィジェット誤展開を軽く抑止する。
fn sanitize_summary_text(raw: &str) -> String {
    let escaped = raw
        .trim()
        .replace("<!--", "&lt;!--")
        .replace("{{", "&#123;&#123;")
        .replace("}}", "&#125;&#125;");

    let mut lines = Vec::new();
    for line in escaped.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            let body = trimmed.trim_start_matches('#').trim();
            if !body.is_empty() {
                lines.push(body.to_string());
            }
        } else {
            lines.push(line.to_string());
        }
    }
    lines.join("\n").trim().to_string()
}

/// 過去の記事（Twitter 日記・通常日記・未生成日のツイート）から OpenKodo へ渡す文脈情報。
#[derive(Clone, Debug, Default)]
pub struct PastDiaryContext {
    /// `(日付, 日記本文抜粋)` のリスト（新しい順）
    pub twitter_diaries: Vec<(String, String)>,
    /// `(日付, タイトル, 本文抜粋)` のリスト（新しい順）
    pub regular_diaries: Vec<(String, String, String)>,
    /// まだ `twitter/YYYY-MM-DD.md` が無い過去日のツイート一覧メモ
    pub ungenerated_days: Vec<(String, Vec<String>)>,
}

pub(crate) fn extract_twitter_diary_prose_full(markdown: &str) -> String {
    let mut in_diary = false;
    let mut lines = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed == "## ゆいの日記" || trimmed == "## 今日のひとこと要約" {
            in_diary = true;
            continue;
        }
        if in_diary {
            if trimmed.starts_with("## ") {
                break;
            }
            lines.push(line);
        }
    }
    lines.join("\n").trim().to_string()
}

fn extract_twitter_diary_prose(markdown: &str) -> String {
    truncate_chars(&extract_twitter_diary_prose_full(markdown), 1000)
}

/// 同日の既存日記ファイル (`content/twitter/YYYY-MM-DD.md`) から抜粋した下書き情報。
/// 取得件数が増えた後の再生成で、既存文章の大枠を壊さず追加分だけ織り込むために使う。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExistingDiaryDraft {
    pub title: String,
    pub body: String,
    pub logged_urls: HashSet<String>,
    pub logged_ids: HashSet<String>,
}

impl ExistingDiaryDraft {
    pub fn contains_tweet(&self, item: &TweetItem) -> bool {
        self.logged_ids.contains(&item.id) || self.logged_urls.contains(&item.url)
    }
}

fn extract_status_id_from_url(url: &str) -> Option<String> {
    let (_, after_status) = url.split_once("/status/")?;
    let digits: String = after_status
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

pub fn extract_existing_diary_draft(markdown: &str, day_str: &str) -> Option<ExistingDiaryDraft> {
    let body = extract_twitter_diary_prose_full(markdown);
    if body.is_empty() {
        return None;
    }

    let raw_heading = extract_title(markdown).unwrap_or_default();
    let without_day = raw_heading
        .trim()
        .strip_prefix(day_str)
        .unwrap_or(raw_heading.trim())
        .trim();
    let title = without_day
        .trim_matches(|c| matches!(c, '「' | '」' | '『' | '』'))
        .trim()
        .to_string();

    let mut logged_urls = HashSet::new();
    let mut logged_ids = HashSet::new();
    let mut in_log_section = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed == "## ツイートログ" {
            in_log_section = true;
            continue;
        }
        if in_log_section && trimmed.starts_with("## ") {
            break;
        }
        if !in_log_section {
            continue;
        }
        let mut rest = trimmed;
        while let Some(pos) = rest.find("([元ツイート](") {
            let after_prefix = &rest[pos + "([元ツイート](".len()..];
            let Some(end_paren) = after_prefix.find(')') else {
                break;
            };
            let url = after_prefix[..end_paren].trim();
            if !url.is_empty() {
                logged_urls.insert(url.to_string());
                if let Some(id) = extract_status_id_from_url(url) {
                    logged_ids.insert(id);
                }
            }
            rest = &after_prefix[end_paren + 1..];
        }
    }

    Some(ExistingDiaryDraft {
        title,
        body,
        logged_urls,
        logged_ids,
    })
}

fn clean_regular_diary_excerpt(markdown: &str) -> String {
    let stripped = strip_leading_h1_and_tag_comments(markdown);
    let mut out = Vec::new();
    for line in stripped.lines() {
        let t = line.trim();
        // ウィジェット行 (`{{...}}`) や画像行 (`![...](...)`) は要約参考には不要なので省く
        if (t.starts_with("{{") && t.ends_with("}}")) || t.starts_with("![") {
            continue;
        }
        out.push(line);
    }
    truncate_chars(&out.join("\n"), 1200)
}

/// 対象日 (`target_day`) より前の過去日について、直近の Twitter 日記・通常日記・未生成ツイートを収集する。
/// 未来の日付はネタバレ・時系列矛盾を防ぐため意図的に除外する。
pub fn collect_past_diary_context(
    content_dir: &Path,
    target_day: &str,
    inbox: &TwitterInboxData,
    cutoff_hour: u8,
) -> PastDiaryContext {
    let mut ctx = PastDiaryContext::default();
    let mut existing_twitter_days = HashSet::new();

    // 1. 過去の Twitter 日記 (`content/twitter/YYYY-MM-DD.md`)
    let twitter_dir = content_dir.join("twitter");
    if let Ok(entries) = fs::read_dir(&twitter_dir) {
        let mut items: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_valid_diary_date(stem) && stem < target_day {
                items.push((stem.to_string(), path));
            }
        }
        items.sort_by(|a, b| b.0.cmp(&a.0));
        for (day, path) in items.into_iter().take(10) {
            if let Ok(md) = fs::read_to_string(&path) {
                let prose = extract_twitter_diary_prose(&md);
                if !prose.is_empty() {
                    existing_twitter_days.insert(day.clone());
                    ctx.twitter_diaries.push((day, prose));
                }
            }
        }
    }

    // 2. まだ記事化されていない過去日のツイート（手動で先に直近の日を生成するとき用）
    let grouped = group_tweets_by_day(&inbox.tweets, cutoff_hour);
    let mut missing_days: Vec<(String, Vec<TweetItem>)> = grouped
        .into_iter()
        .filter(|(d, items)| {
            d.as_str() < target_day && !existing_twitter_days.contains(d) && !items.is_empty()
        })
        .collect();
    missing_days.sort_by(|a, b| b.0.cmp(&a.0));
    for (day, items) in missing_days.into_iter().take(4) {
        let lines: Vec<String> = items
            .into_iter()
            .take(20)
            .map(|t| {
                format!(
                    "[{}] @{}: {}",
                    format_tweet_hhmm_jst(&t.created_at),
                    t.handle,
                    truncate_chars(&t.text.replace('\n', " / "), 200)
                )
            })
            .collect();
        ctx.ungenerated_days.push((day, lines));
    }

    // 3. 通常の個人日記 (`content/diary/*.md`) の直近記事
    let diary_dir = content_dir.join("diary");
    if let Ok(entries) = fs::read_dir(&diary_dir) {
        let mut items: Vec<(String, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(date) = extract_diary_date_from_stem(stem) else {
                continue;
            };
            if date.as_str() < target_day {
                items.push((date, stem.to_string(), path));
            }
        }
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (date, stem, path) in items.into_iter().take(7) {
            if let Ok(md) = fs::read_to_string(&path) {
                let title = extract_title(&md).unwrap_or(stem);
                let excerpt = clean_regular_diary_excerpt(&md);
                if !excerpt.is_empty() {
                    ctx.regular_diaries.push((date, title, excerpt));
                }
            }
        }
    }

    ctx
}

fn build_openkodo_system_prompt(extra_prompt: &str, has_existing_draft: bool) -> String {
    let mut system = String::from(
        "あなたは『結衣（ゆい）』という 14 歳の妹として、大好きなお兄ちゃんの日常や過去の出来事をそばで見ながら書いている公開日記『ゆいの観察日記』を綴ります。\n\n\
         いちばん大事なこと（血の通った感情表現と語り口）:\n\
         - ホームページを訪れてくれた第三者の読者に向けて、妹がおしゃべり感覚で「うちの兄が今日こんなことやっててさ」と愚痴ったり笑ったり嬉しそうに語ったりする、**感情ゆたかで人間味のある日記**にしてください。\n\
         - **機械的な報告文や「だ・である調」のエッセイ文体は絶対 NG です。**（文末が「〜していた。」「〜だそうだ。」「〜らしい。」「〜という感じ。」ばかりになる乾いた解説・実況調は避けてください）\n\
         - 14 歳の女の子らしい柔らかい話し言葉、感嘆符（`！`・`？`）、余韻のある間（`……`）を自然に交えて、喜び・呆れ・心配・ちょっとした嫉妬や照れなど、その場その場の気持ちの動きがそのまま声になって聞こえてくる文章にしてください。\n\
         - ただし、お兄ちゃん本人に宛てた私信（「お兄ちゃん、今日もお疲れさま！早く寝てね」と直接本人に呼びかける手紙）にはせず、あくまで**読んでくれる誰かに話しかけたり、ひとりごとみたいに気持ちをこぼしたりする公開日記**にしてください。\n\n\
         結衣の性格（ツンデレだけど根っこは兄思い）:\n\
         - 一人称は『ゆい』、兄は『お兄ちゃん』。敬語は一切使わない親しいタメ口。\n\
         - お兄ちゃんの無茶やズレたこだわりには可愛くツッコむけれど、冷たく突き放したり見下したりは絶対しません。根底にある「お兄ちゃんのことが大好きで心配で、いちばん尊敬してる」気持ちが言葉の端々から滲むように書いてください。\n\
         - 頑張りや夜更かしには本気で心配してそわそわしたり、すごい成果が出た日は照れ隠ししつつ嬉しそうに自慢したりして、感情の揺れや温かさを出してください。\n\
         - 表情や仕草のト書き（括弧書きの短い描写）も感情が動いた場面に 1〜3 箇所ほど自然に混ぜて構いませんが、毎回段落の終わりに決まった形で付けるようなワンパターンは避けてください。\n\
         - 書き出しの挨拶や決め台詞を毎日同じフレーズに固定せず、その日の出来事や気分に合う自然な入り方で始めてください。\n\n\
         読みやすさと構成:\n\
         - **1 行目**に必ず `TITLE: ` に続けて、読者が思わず中身を開きたくなる感情のこもった短いタイトル（**8〜20 文字程度**、カギ括弧 `「」` 不要、例: `TITLE: バケツプリンと深夜の実装`）を書いてください。\n\
         - **2 行目**に必ず `TAGS: ` に続けて、その日の出来事・話題を表す自然な日本語の短いタグを **3〜4 個** カンマ区切りで書いてください（`#` 不要・`twitter-diary` やアカウント名は入れない、例: `TAGS: 大学生活, Rust, 料理, 献血`）。手順として **①まず本文の具体的な話題だけから 3〜4 個を選び、②既存タグ一覧がある場合は表記ゆれ（例: `Rust言語`→`Rust`、`大学`→`大学生活`）を揃える目的だけで同じ意味の既存タグへ寄せてください**。当てはまらないのに無理やり既存タグへ寄せないこと。また、語り手が妹（ゆい）でお兄ちゃんを見守る形式なだけなので「家族」「兄妹」「兄弟」「妹」「日常」「日記」「雑談」のような枠組みだけのタグは付けず（両親や実家が主役の日のみ「家族」可）、「昼夜逆転」「夜更かし」「睡眠」も本当にその日の主役だった時だけ付けてください。\n\
         - **3 行目**に `MEMORY_UPDATE: ` に続けて、今後の日記や返信で覚えておくべき「お兄ちゃんについての新しい恒久的な事実（趣味・よく遊ぶゲーム・食の好み・口癖・大学や生活リズム・よく出てくる人や話題など）」があれば **1〜2 個の短い箇条書き（なければ `なし`）** で書いてください。天気やその日限りの出来事、すでにメモにある内容は書かないでください。\n\
         - **4 行目**は空行にし、**5 行目以降**に本文を **500〜1,000文字程度（3〜5 段落）** で書いてください。\n\
         - 時刻表みたいに順番になぞる作業報告はやめて、その日いちばん心が動いた流れを 2〜3 個選んで会話みたいに自然に繋いでください（意味の薄い一言だけの投稿は無理に拾わなくて OK）。\n\
         - 画像が添付されている時は、写真やスクリーンショットに写っている内容（料理や飲み物・ゲーム画面・作業画面・風景や可愛いもの等）も自然に読み取って、妹らしい反応やツッコミ・感想に活かしてください。\n\
         - 専門用語・ネットスラング・過去の経緯（こないだから格闘していた〇〇など）が出る時は、教科書みたいに説明するのではなく、「なんか難しそうな〇〇って仕組みを夜中まで弄っててさ」のように妹目線の自然な言い換えで、背景を知らない読者にも雰囲気が伝わるようにしてください。\n\
         - 「ツイート」「X の投稿」「AI要約」などのメタ言葉や、書かれていない事実の捏造、仮定・予定（「〜したら困る」等）と既成事実の取り違えはしないでください。\n\
         - 本文出力には Markdown の見出し (`#` や `##`) や前置きコメントは書かないでください。",
    );
    if has_existing_draft {
        system.push_str(
            "\n\n既存記事の追記・更新ルール（重要）:\n\
             - この対象日にはすでに途中まで書いた『既存タイトル』と『既存本文』があります。文章をゼロから別物に書き直さないでください。\n\
             - **既存タイトルや前半の書き出し・段落構成・言い回しの大枠をできるだけそのまま活かしつつ**、新しく増えた出来事（`[追加分]`）だけを自然な流れになる位置（主に後半や結び付近）へ馴染ませて追記・微調整してください。\n\
             - すでに書いた内容を削ったり別人みたいに表現を変えすぎたりせず、最後の締めと追記部分だけが自然に繋がるよう整えてください（最大 1,200 文字程度までなら既存文を活かす方を優先して構いません）。",
        );
    }
    if !extra_prompt.trim().is_empty() {
        system.push_str("\n\n追加の指示:\n");
        system.push_str(extra_prompt.trim());
    }
    system
}

fn build_openkodo_user_header(
    day: &str,
    tweets: &[TweetItem],
    past: &PastDiaryContext,
    existing_draft: Option<&ExistingDiaryDraft>,
    memory: &str,
    existing_tags: &str,
) -> String {
    let mut user = if let Some(draft) = existing_draft {
        let new_count = tweets.iter().filter(|t| !draft.contains_tweet(t)).count();
        format!(
            "対象日: {day}\n本日のツイート件数: {}件（うち今回の追加分: {new_count}件）\n\n",
            tweets.len()
        )
    } else {
        format!("対象日: {day}\n本日のツイート件数: {}件\n\n", tweets.len())
    };

    if !existing_tags.trim().is_empty() {
        user.push_str(&format!(
            "【参考：既存の Twitter 日記タグ（表記ゆれ統一用・該当しない話題は無理に選ばず新規タグを作ってOK）】\n{existing_tags}\n\n"
        ));
    }

    if !memory.trim().is_empty() {
        user.push_str(&format!(
            "【ゆいが覚えているお兄ちゃんについてのメモ（非公開・参考用）】\n\
             ※ メモ自体の存在や私的すぎる表現はそのまま書かず、自然な背景知識として活かしてください。\n\
             {}\n\n",
            truncate_chars(memory, MAX_MEMORY_CHARS)
        ));
    }

    if !past.twitter_diaries.is_empty()
        || !past.regular_diaries.is_empty()
        || !past.ungenerated_days.is_empty()
    {
        user.push_str("【参考：お兄ちゃんの最近の過去日記・これまでの流れ（読者向け文脈の補足用）】\n");
        for (d, prose) in &past.twitter_diaries {
            user.push_str(&format!("- {d} のゆいの Twitter 日記:\n  {}\n", prose.replace('\n', "\n  ")));
        }
        for (d, lines) in &past.ungenerated_days {
            user.push_str(&format!("- {d} の過去ツイートメモ:\n"));
            for l in lines {
                user.push_str(&format!("  - {l}\n"));
            }
        }
        for (d, title, excerpt) in &past.regular_diaries {
            user.push_str(&format!(
                "- {d} の通常ブログ日記『{title}』:\n  {}\n",
                excerpt.replace('\n', "\n  ")
            ));
        }
        user.push('\n');
    }

    if let Some(draft) = existing_draft {
        let title_label = if draft.title.is_empty() {
            "（未設定）"
        } else {
            draft.title.as_str()
        };
        user.push_str(&format!(
            "【すでに公開済みのこの日の『ゆいの日記』原文（大枠・書き出し・言い回しをできるだけ維持すること）】\n\
             既存タイトル: {title_label}\n\
             既存本文:\n\
             {}\n\n\
             ※ お願い: 上の『既存タイトル』と『既存本文』の大枠を壊さずにそのまま活かした上で、下の `[追加分]` の出来事だけを違和感なく後半などへ織り交ぜて更新してください。\n\n",
            draft.body
        ));
        user.push_str("【本日のツイートログ（[追加分] を既存日記へ自然に織り込む）】\n");
    } else {
        user.push_str("【本日のツイートログ（これをもとに外部読者向けの公開観察日記を書く）】\n");
    }

    user
}

fn format_single_tweet_prompt_block(item: &TweetItem, existing_draft: Option<&ExistingDiaryDraft>) -> String {
    let hhmm = format_tweet_hhmm_jst(&item.created_at);
    let mut flags = Vec::new();
    if let Some(draft) = existing_draft {
        if draft.contains_tweet(item) {
            flags.push("既出".to_string());
        } else {
            flags.push("追加分".to_string());
        }
    }
    if item.is_reply {
        flags.push("reply".to_string());
    }
    if item.is_retweet {
        flags.push("repost".to_string());
    }
    if item.is_quote {
        flags.push("quote".to_string());
    }
    if !item.media_urls.is_empty() {
        flags.push(format!("画像{}枚", item.media_urls.len()));
    }
    let flag_note = if flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", flags.join(", "))
    };
    let text_part = if item.text.trim().is_empty() && !item.media_urls.is_empty() {
        "（画像のみの投稿）".to_string()
    } else {
        item.text.replace('\n', " / ")
    };
    let mut out = format!("- [{hhmm}] @{}{flag_note}: {}\n", item.handle, text_part);
    if item.is_quote
        && let Some(ref qt) = item.quoted_text
    {
        let qa = item.quoted_author.as_deref().unwrap_or("不明");
        out.push_str(&format!("  引用({qa}): {}\n", qt.replace('\n', " / ")));
    }
    out
}

/// テキスト版の `user` 文字列と、画像付きツイートがある場合は OpenAI 互換マルチモーダル配列を返す。
pub fn build_openkodo_user_content(
    day: &str,
    tweets: &[TweetItem],
    past: &PastDiaryContext,
    existing_draft: Option<&ExistingDiaryDraft>,
    memory: &str,
    existing_tags: &str,
) -> (String, serde_json::Value) {
    let header = build_openkodo_user_header(day, tweets, past, existing_draft, memory, existing_tags);
    let mut plain_text = header.clone();
    let has_any_images = tweets.iter().any(|t| !t.media_urls.is_empty());

    for item in tweets {
        plain_text.push_str(&format_single_tweet_prompt_block(item, existing_draft));
    }

    if !has_any_images {
        return (plain_text.clone(), serde_json::Value::String(plain_text));
    }

    let mut parts: Vec<serde_json::Value> = Vec::new();
    let mut text_buf = header;

    for item in tweets {
        text_buf.push_str(&format_single_tweet_prompt_block(item, existing_draft));
        if !item.media_urls.is_empty() {
            parts.push(serde_json::json!({ "type": "text", "text": text_buf }));
            text_buf = String::new();
            for url in &item.media_urls {
                parts.push(serde_json::json!({
                    "type": "image_url",
                    "image_url": { "url": url }
                }));
            }
        }
    }
    if !text_buf.is_empty() {
        parts.push(serde_json::json!({ "type": "text", "text": text_buf }));
    }

    (plain_text, serde_json::Value::Array(parts))
}

pub struct OpenKodoSummaryRequest<'a> {
    pub base_url: &'a str,
    pub api_key: &'a str,
    pub model: &'a str,
    pub day: &'a str,
    pub tweets: &'a [TweetItem],
    pub past: &'a PastDiaryContext,
    pub extra_prompt: &'a str,
    pub existing_draft: Option<&'a ExistingDiaryDraft>,
    pub memory: &'a str,
    pub existing_tags: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedDiary {
    pub title: String,
    pub tags: Vec<String>,
    pub memory_update: Option<String>,
    pub body: String,
}

fn sanitize_diary_title(raw: &str) -> String {
    let cleaned = raw
        .trim()
        .trim_start_matches('#')
        .trim()
        .trim_matches(|c| matches!(c, '「' | '」' | '『' | '』' | '"' | '\''))
        .replace("<!--", "")
        .replace(['<', '>', '{', '}'], "");
    let one_line: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&one_line, 36)
}

fn fallback_title_from_tweets(tweets: &[TweetItem]) -> String {
    for t in tweets {
        let one_line: String = t.text.split_whitespace().collect::<Vec<_>>().join(" ");
        let trimmed = one_line
            .trim()
            .trim_matches(|c| matches!(c, '「' | '」' | '『' | '』' | '"' | '\''));
        if !trimmed.is_empty() {
            let clean = sanitize_diary_title(trimmed);
            if !clean.is_empty() {
                return truncate_chars(&clean, 18);
            }
        }
    }
    "お兄ちゃんのTwitter日記".to_string()
}

/// OpenKodo 応答テキストから `TITLE:` / `TAGS:` / `MEMORY_UPDATE:` と残りの『ゆいの日記』本文を分離する。
pub fn parse_generated_diary(raw: &str, tweets: &[TweetItem]) -> Option<GeneratedDiary> {
    let cleaned = strip_think_blocks(raw);
    let lines: Vec<&str> = cleaned.trim().lines().collect();
    if lines.is_empty() {
        return None;
    }

    let mut extracted_title: Option<String> = None;
    let mut extracted_tags: Vec<String> = Vec::new();
    let mut memory_lines: Vec<String> = Vec::new();
    let mut in_memory_block = false;
    let mut body_start_idx = 0usize;

    for (idx, line) in lines.iter().enumerate().take(10) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" {
            if in_memory_block || extracted_title.is_some() || !extracted_tags.is_empty() {
                in_memory_block = false;
                body_start_idx = idx + 1;
            }
            continue;
        }
        let t = trimmed.trim_start_matches('#').trim();
        if let Some(rest) = t
            .strip_prefix("TITLE:")
            .or_else(|| t.strip_prefix("TITLE："))
            .or_else(|| t.strip_prefix("title:"))
            .or_else(|| t.strip_prefix("タイトル:"))
            .or_else(|| t.strip_prefix("タイトル："))
        {
            in_memory_block = false;
            let title = sanitize_diary_title(rest);
            if !title.is_empty() {
                extracted_title = Some(title);
            }
            body_start_idx = idx + 1;
            continue;
        }
        if let Some(rest) = t
            .strip_prefix("TAGS:")
            .or_else(|| t.strip_prefix("TAGS："))
            .or_else(|| t.strip_prefix("tags:"))
            .or_else(|| t.strip_prefix("タグ:"))
            .or_else(|| t.strip_prefix("タグ："))
        {
            in_memory_block = false;
            extracted_tags = sanitize_ai_tags(rest);
            body_start_idx = idx + 1;
            continue;
        }
        if let Some(rest) = t
            .strip_prefix("MEMORY_UPDATE:")
            .or_else(|| t.strip_prefix("MEMORY_UPDATE："))
            .or_else(|| t.strip_prefix("memory_update:"))
            .or_else(|| t.strip_prefix("メモリ更新:"))
            .or_else(|| t.strip_prefix("メモリ更新："))
        {
            let r = rest.trim();
            if !r.is_empty() && !is_empty_memory_marker(r) {
                memory_lines.push(r.to_string());
            }
            in_memory_block = true;
            body_start_idx = idx + 1;
            continue;
        }
        if in_memory_block && (trimmed.starts_with("- ") || trimmed.starts_with("・")) {
            if !is_empty_memory_marker(trimmed) {
                memory_lines.push(trimmed.to_string());
            }
            body_start_idx = idx + 1;
            continue;
        }
        break;
    }

    // 区切り線 (`---`) や先頭空行だけ軽く読み飛ばして本文を整える
    let mut body_lines = Vec::new();
    let mut skipped_leading = false;
    for line in &lines[body_start_idx..] {
        let t = line.trim();
        if !skipped_leading && (t.is_empty() || t == "---") {
            continue;
        }
        skipped_leading = true;
        body_lines.push(*line);
    }

    let body = sanitize_summary_text(&body_lines.join("\n"));
    if body.is_empty() {
        return None;
    }

    let title = extracted_title.unwrap_or_else(|| fallback_title_from_tweets(tweets));
    let memory_update = if memory_lines.is_empty() {
        None
    } else {
        Some(memory_lines.join("\n"))
    };
    Some(GeneratedDiary {
        title,
        tags: extracted_tags,
        memory_update,
        body,
    })
}

enum OpenKodoAttemptOutcome {
    Generated(GeneratedDiary),
    Empty {
        should_retry_low_reasoning: bool,
        reason_detail: String,
    },
}

fn evaluate_openkodo_response(
    raw_text: &str,
    model: &str,
    tweets: &[TweetItem],
) -> Result<OpenKodoAttemptOutcome, String> {
    let parsed: OpenKodoChatResponse = serde_json::from_str(raw_text)
        .map_err(|e| format!("OpenKodo API JSON パース失敗: {e}"))?;

    if let Some(err) = parsed.error.as_ref().filter(|v| !v.is_null()) {
        return Err(format!("OpenKodo API エラー応答 ({model}): {err}"));
    }

    let Some(first_choice) = parsed.choices.and_then(|mut c| {
        if c.is_empty() {
            None
        } else {
            Some(c.remove(0))
        }
    }) else {
        return Ok(OpenKodoAttemptOutcome::Empty {
            should_retry_low_reasoning: false,
            reason_detail: format!("model={model}, choices が空"),
        });
    };

    if let Some(err) = first_choice.response_error.as_ref().filter(|v| !v.is_null()) {
        return Err(format!("OpenKodo API 推論エラー ({model}): {err}"));
    }

    let finish_reason = first_choice
        .finish_reason
        .as_deref()
        .unwrap_or("unknown");
    let completion_tokens = parsed
        .usage
        .as_ref()
        .and_then(|u| u.completion_tokens)
        .unwrap_or(0);
    let reasoning_tokens = parsed
        .usage
        .as_ref()
        .and_then(|u| u.completion_tokens_details.as_ref())
        .and_then(|d| d.reasoning_tokens)
        .unwrap_or(0);

    let Some(message) = first_choice.message else {
        return Ok(OpenKodoAttemptOutcome::Empty {
            should_retry_low_reasoning: finish_reason == "length",
            reason_detail: format!(
                "model={model}, finish_reason={finish_reason}, completion_tokens={completion_tokens}, reasoning_tokens={reasoning_tokens}, message=null"
            ),
        });
    };

    let reasoning_chars = value_text_char_len(message.reasoning_content.as_ref())
        + value_text_char_len(message.reasoning.as_ref());

    if let Some(content_str) = message.content.as_ref().and_then(extract_openkodo_content) {
        if let Some(generated) = parse_generated_diary(&content_str, tweets) {
            return Ok(OpenKodoAttemptOutcome::Generated(generated));
        }
        let content_chars = content_str.chars().count();
        return Ok(OpenKodoAttemptOutcome::Empty {
            should_retry_low_reasoning: finish_reason == "length"
                || reasoning_chars > 0
                || reasoning_tokens > 0,
            reason_detail: format!(
                "model={model}, finish_reason={finish_reason}, completion_tokens={completion_tokens}, reasoning_tokens={reasoning_tokens}, reasoning_chars={reasoning_chars}, content_chars={content_chars} (本文が空)"
            ),
        });
    }

    Ok(OpenKodoAttemptOutcome::Empty {
        should_retry_low_reasoning: finish_reason == "length"
            || reasoning_chars > 0
            || reasoning_tokens > 0,
        reason_detail: format!(
            "model={model}, finish_reason={finish_reason}, completion_tokens={completion_tokens}, reasoning_tokens={reasoning_tokens}, reasoning_chars={reasoning_chars}, content=empty"
        ),
    })
}

async fn post_openkodo_completion(
    client: &reqwest::Client,
    endpoint: &str,
    api_key: &str,
    body: &serde_json::Value,
    model: &str,
    tweets: &[TweetItem],
) -> Result<OpenKodoAttemptOutcome, String> {
    let resp = client
        .post(endpoint)
        .bearer_auth(api_key)
        .timeout(StdDuration::from_secs(OPENKODO_HTTP_TIMEOUT_SECS))
        .json(body)
        .send()
        .await
        .map_err(|e| format!("OpenKodo API 通信失敗: {e}"))?;

    let status = resp.status();
    let raw_text = resp
        .text()
        .await
        .map_err(|e| format!("OpenKodo API レスポンス読込失敗: {e}"))?;

    if !status.is_success() {
        let preview: String = raw_text.chars().take(240).collect();
        return Err(format!("OpenKodo API HTTP {status}: {preview}"));
    }

    evaluate_openkodo_response(&raw_text, model, tweets)
}

pub async fn request_openkodo_summary(
    client: &reqwest::Client,
    params: &OpenKodoSummaryRequest<'_>,
) -> Result<GeneratedDiary, String> {
    let system = build_openkodo_system_prompt(params.extra_prompt, params.existing_draft.is_some());
    let (plain_user_text, user_content) = build_openkodo_user_content(
        params.day,
        params.tweets,
        params.past,
        params.existing_draft,
        params.memory,
        params.existing_tags,
    );
    let has_images = user_content.is_array();
    let endpoint = format!("{}/chat/completions", params.base_url.trim_end_matches('/'));
    let mut body = serde_json::json!({
        "model": params.model,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": user_content }
        ],
        "temperature": 0.72,
        "max_tokens": OPENKODO_PRIMARY_MAX_TOKENS
    });

    let primary_res = post_openkodo_completion(
        client,
        &endpoint,
        params.api_key,
        &body,
        params.model,
        params.tweets,
    )
    .await;

    // 添付画像の取得失敗 (404 等) やテキスト専用モデルで HTTP 4xx になった場合はテキストのみでフォールバックする
    let outcome = match primary_res {
        Err(err) if has_images && err.starts_with("OpenKodo API HTTP 4") => {
            eprintln!(
                "[twitter-diary] multimodal OpenKodo request failed ({err}); falling back to text-only"
            );
            body["messages"][1]["content"] = serde_json::Value::String(plain_user_text);
            post_openkodo_completion(
                client,
                &endpoint,
                params.api_key,
                &body,
                params.model,
                params.tweets,
            )
            .await?
        }
        other => other?,
    };

    let first_detail = match outcome {
        OpenKodoAttemptOutcome::Generated(diary) => return Ok(diary),
        OpenKodoAttemptOutcome::Empty {
            should_retry_low_reasoning: false,
            reason_detail,
        } => {
            return Err(format!(
                "OpenKodo API から空の応答が返りました ({reason_detail})"
            ));
        }
        OpenKodoAttemptOutcome::Empty {
            should_retry_low_reasoning: true,
            reason_detail,
        } => reason_detail,
    };

    // 推論トークンだけで max_tokens を使い切った場合のみ、推論を抑えつつ上限を増やして 1 回だけ再試行する
    body["max_tokens"] = serde_json::json!(OPENKODO_FALLBACK_MAX_TOKENS);
    body["reasoning_effort"] = serde_json::json!("low");

    match post_openkodo_completion(
        client,
        &endpoint,
        params.api_key,
        &body,
        params.model,
        params.tweets,
    )
    .await
    {
        Ok(OpenKodoAttemptOutcome::Generated(diary)) => Ok(diary),
        Ok(OpenKodoAttemptOutcome::Empty { reason_detail, .. }) => Err(format!(
            "OpenKodo API から空の応答が返りました (初回: {first_detail} / 再試行: {reason_detail})"
        )),
        Err(retry_err) => Err(format!(
            "OpenKodo API 再試行も失敗しました (初回: {first_detail} / 再試行: {retry_err})"
        )),
    }
}

/// 方式②（ゆいの観察日記＋時系列ツイートログ）の Markdown を組み立てる。
pub fn format_twitter_diary_markdown(
    day: NaiveDate,
    cutoff_hour: u8,
    tweets: &[TweetItem],
    generated: &GeneratedDiary,
) -> String {
    let day_str = day.format("%Y-%m-%d").to_string();
    let mut tags = vec!["twitter-diary".to_string()];
    for t in &generated.tags {
        if !tags.iter().any(|existing| existing.eq_ignore_ascii_case(t)) {
            tags.push(t.clone());
        }
    }
    let clean_title = if generated.title.trim().is_empty() {
        "お兄ちゃんのTwitter日記".to_string()
    } else {
        sanitize_diary_title(&generated.title)
    };

    let mut md = format!(
        "# {day_str}「{clean_title}」\n\
         <!-- tags: {} -->\n\n\
         > 集計期間: {}（対象: {} 件）\n\n\
         ## ゆいの日記\n\n\
         {}\n\n\
         ## ツイートログ\n\n\
         <details>\n\
         <summary>ツイートログ（{}件）</summary>\n\n",
        tags.join(", "),
        day_window_label(day, cutoff_hour),
        tweets.len(),
        sanitize_summary_text(&generated.body),
        tweets.len(),
    );

    for item in tweets {
        let hhmm = format_tweet_hhmm_jst(&item.created_at);
        let mut kind_badges: Vec<String> = Vec::new();
        if item.is_retweet {
            kind_badges.push("RP".to_string());
        }
        if item.is_reply {
            kind_badges.push("返信".to_string());
        }
        if item.is_quote {
            kind_badges.push("引用".to_string());
        }
        if !item.media_urls.is_empty() {
            kind_badges.push(format!("画像{}枚", item.media_urls.len()));
        }
        let badge = if kind_badges.is_empty() {
            String::new()
        } else {
            format!(" `[{}]`", kind_badges.join("/"))
        };

        md.push_str(&format!(
            "- **{}** `@{}`{} ([元ツイート]({}))\n",
            hhmm,
            escape_tweet_text_for_markdown(&item.handle),
            badge,
            item.url
        ));

        if !item.text.trim().is_empty() {
            let safe_text = escape_tweet_text_for_markdown(&item.text);
            for line in safe_text.lines() {
                let line_trimmed = line.trim();
                if line_trimmed.is_empty() {
                    continue;
                }
                // リスト項目配下の段落として崩れないよう、先頭記号をエスケープしつつインデントする
                md.push_str(&format!("  {}\n", line_trimmed));
            }
        }

        if item.is_quote {
            let qa = item
                .quoted_author
                .as_deref()
                .map(escape_tweet_text_for_markdown)
                .unwrap_or_else(|| "引用元".to_string());
            let qt = item
                .quoted_text
                .as_deref()
                .map(escape_tweet_text_for_markdown)
                .unwrap_or_default();
            if let Some(ref qu) = item.quoted_url {
                md.push_str(&format!("  > 引用 [{qa}]({qu})"));
            } else {
                md.push_str(&format!("  > 引用 {qa}"));
            }
            if !qt.is_empty() {
                md.push_str(": ");
                md.push_str(&qt.replace('\n', " "));
            }
            md.push('\n');
        }
        md.push('\n');
    }

    md.push_str("</details>\n");
    md
}

/// 指定された Twitter 日 (`YYYY-MM-DD`) を OpenKodo 並列制限 (`Semaphore`) 付きで要約・保存する。
pub async fn summarize_and_write_day(
    state: &AppState,
    client: &reqwest::Client,
    day_str: &str,
) -> Result<SummarizedDayInfo, String> {
    let _permit = state
        .twitter_jobs
        .semaphore
        .acquire()
        .await
        .map_err(|_| "ジョブキューが終了しました。".to_string())?;
    summarize_and_write_day_with_permit(state, client, day_str).await
}

async fn summarize_and_write_day_with_permit(
    state: &AppState,
    client: &reqwest::Client,
    day_str: &str,
) -> Result<SummarizedDayInfo, String> {
    let day = NaiveDate::parse_from_str(day_str, "%Y-%m-%d")
        .map_err(|_| "日付は YYYY-MM-DD 形式で指定してください。".to_string())?;
    let api_key = state
        .twitter_env
        .openkodo_api_key
        .as_deref()
        .ok_or_else(|| "OPENKODO_API_KEY が未設定のため要約を実行できません。".to_string())?;

    let cfg = state.twitter_config.get();
    let inbox = state.twitter_inbox.snapshot();
    let mut grouped = group_tweets_by_day(&inbox.tweets, cfg.cutoff_hour);
    let tweets = grouped.remove(day_str).unwrap_or_default();
    if tweets.is_empty() {
        return Err(format!("{day_str} のツイートが 0 件のためスキップしました。"));
    }

    let past_ctx = collect_past_diary_context(&state.content_dir, day_str, &inbox, cfg.cutoff_hour);

    let slug = format!("twitter/{day_str}");
    let target_path = state.content_dir.join(format!("{slug}.md"));
    let parsed_existing = fs::read_to_string(&target_path)
        .ok()
        .and_then(|md| extract_existing_diary_draft(&md, day_str));
    let prev_tweet_count = inbox
        .summarized_days
        .get(day_str)
        .map(|info| info.tweet_count);
    let existing_draft = parsed_existing.as_ref().filter(|draft| {
        let has_unlogged_tweet = tweets.iter().any(|t| !draft.contains_tweet(t));
        let count_grew_without_urls =
            draft.logged_urls.is_empty() && prev_tweet_count.is_some_and(|c| c < tweets.len());
        has_unlogged_tweet || count_grew_without_urls
    });

    let memory_text = state.twitter_memory.get().content;
    let existing_tag_counts = collect_twitter_tag_counts_map(&state.content_dir, &cfg.handles);
    let existing_tags_text = format_existing_tags_prompt_list(&existing_tag_counts);
    let generated = request_openkodo_summary(
        client,
        &OpenKodoSummaryRequest {
            base_url: &state.twitter_env.openkodo_base_url,
            api_key,
            model: &cfg.openkodo_model,
            day: day_str,
            tweets: &tweets,
            past: &past_ctx,
            extra_prompt: &cfg.extra_prompt,
            existing_draft,
            memory: &memory_text,
            existing_tags: &existing_tags_text,
        },
    )
    .await?;

    let markdown = format_twitter_diary_markdown(day, cfg.cutoff_hour, &tweets, &generated);
    write_atomic(&target_path, markdown.as_bytes())
        .map_err(|e| format!("記事ファイルの保存に失敗しました: {e}"))?;

    if cfg.memory_auto_update
        && let Some(ref mem_update) = generated.memory_update
        && let Err(err) = state
            .twitter_memory
            .apply_update(mem_update, &format!("{day_str} の日記生成から自動追記"))
    {
        eprintln!("[twitter-diary] failed to update memory for {day_str}: {err}");
    }

    let info = SummarizedDayInfo {
        generated_at: Utc::now().with_timezone(&jst_offset()).to_rfc3339(),
        tweet_count: tweets.len(),
        model: cfg.openkodo_model,
        slug,
    };
    state
        .twitter_inbox
        .mark_day_summarized(day_str, info.clone())
        .map_err(|e| format!("要約履歴の保存に失敗しました: {e}"))?;

    Ok(info)
}

/// 指定日の Twitter 日記生成をバックグラウンドキューへ投入する（重複投入時は `Ok(false)`）。
pub fn enqueue_twitter_day(state: Arc<AppState>, day_str: &str) -> Result<bool, String> {
    if !is_valid_diary_date(day_str) {
        return Err("日付は YYYY-MM-DD 形式で指定してください。".to_string());
    }
    if state.twitter_env.openkodo_api_key.is_none() {
        return Err("OPENKODO_API_KEY が未設定のため要約を実行できません。".to_string());
    }

    let cfg = state.twitter_config.get();
    let inbox = state.twitter_inbox.snapshot();
    let grouped = group_tweets_by_day(&inbox.tweets, cfg.cutoff_hour);
    if grouped.get(day_str).is_none_or(Vec::is_empty) {
        return Err(format!("{day_str} のツイートが 0 件のためスキップしました。"));
    }

    let Some(epoch) = state.twitter_jobs.try_claim(day_str, TwitterJobState::Queued) else {
        return Ok(false);
    };
    let mut cancel_rx = state.twitter_jobs.subscribe_cancel();

    let day = day_str.to_string();
    tokio::spawn(async move {
        let _guard = JobActiveGuard {
            state: Arc::clone(&state),
            day: day.clone(),
            epoch,
        };
        let _permit = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = state.twitter_jobs.semaphore.acquire() => match res {
                Ok(p) => p,
                Err(_) => return,
            }
        };
        if state.twitter_jobs.current_epoch() != epoch {
            return;
        }
        state
            .twitter_jobs
            .set_state(&day, epoch, TwitterJobState::Running);
        let outcome = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = summarize_and_write_day_with_permit(&state, state.twitter_jobs.client(), &day) => res,
        };
        if let Err(err) = outcome {
            eprintln!("[twitter-diary] manual/queued summarize failed for {day}: {err}");
            state.twitter_inbox.record_error(format!("{day}: {err}"));
        }
    });

    Ok(true)
}

/// 締切を過ぎた未要約日を検出し、存在する分を順に OpenKodo 要約する（バックグラウンドタスクから呼ばれる）。
pub async fn process_due_twitter_days(
    state: &AppState,
    client: &reqwest::Client,
    now_utc: DateTime<Utc>,
) -> usize {
    if state.twitter_env.openkodo_api_key.is_none() {
        return 0;
    }
    let cfg = state.twitter_config.get();
    if !cfg.enabled {
        return 0;
    }

    let inbox = state.twitter_inbox.snapshot();
    if let (Some(err), Some(last_attempt)) = (&inbox.last_error, inbox.last_attempt_unix)
        && !err.is_empty()
        && unix_now_i64().saturating_sub(last_attempt) < RETRY_COOLDOWN_SECS
    {
        return 0;
    }

    let mut cancel_rx = state.twitter_jobs.subscribe_cancel();
    let due_days = find_due_unsummarized_days(&inbox, cfg.cutoff_hour, now_utc);
    let mut processed = 0usize;
    for day in due_days {
        let Some(epoch) = state.twitter_jobs.try_claim(&day, TwitterJobState::Running) else {
            continue;
        };
        let res = tokio::select! {
            _ = cancel_rx.changed() => {
                state.twitter_jobs.release(&day, epoch);
                break;
            }
            r = summarize_and_write_day(state, client, &day) => r,
        };
        state.twitter_jobs.release(&day, epoch);
        match res {
            Ok(_) => processed += 1,
            Err(err) => {
                eprintln!("[twitter-diary] failed to summarize {day}: {err}");
                state.twitter_inbox.record_error(format!("{day}: {err}"));
                break;
            }
        }
    }
    processed
}

/// バックグラウンドで 5 分おきに締切日をチェックし、自動要約を行う Tokio タスクを起動する。
pub fn spawn_background_scheduler(state: Arc<AppState>) {
    tokio::spawn(async move {
        // 起動直後に他の初期化と競合しないよう少し待つ
        tokio::time::sleep(StdDuration::from_secs(10)).await;
        let mut ticker = tokio::time::interval(StdDuration::from_secs(SCHEDULER_POLL_SECS));
        loop {
            ticker.tick().await;
            let client = state.twitter_jobs.client().clone();
            let _ = process_due_twitter_days(&state, &client, Utc::now()).await;
        }
    });
}

/// -------------------------------------------------------------------------
/// 管理 UI (`/_admin/twitter`, `/_admin/twitter/generate`)
/// -------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct TwitterAdminQuery {
    pub saved: Option<String>,
    pub generated: Option<String>,
    pub queued: Option<String>,
    pub already: Option<String>,
    pub cancelled: Option<String>,
    pub tags_queued: Option<String>,
    pub memory_saved: Option<String>,
    pub memory_queued: Option<String>,
}

#[derive(Deserialize)]
pub struct TwitterConfigForm {
    csrf_token: String,
    #[serde(default)]
    enabled: Option<String>,
    handles: String,
    #[serde(default)]
    include_replies: Option<String>,
    #[serde(default)]
    include_retweets: Option<String>,
    #[serde(default)]
    include_quotes: Option<String>,
    cutoff_hour: String,
    openkodo_model: String,
    extra_prompt: String,
    #[serde(default)]
    memory_auto_update: Option<String>,
}

#[derive(Deserialize)]
pub struct TwitterGenerateForm {
    csrf_token: String,
    day: String,
}

/// `GET /_admin/twitter` — Twitter 日記の収集設定・日別まとめ状況・手動生成画面。
pub async fn show_twitter_admin(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Query(query): Query<TwitterAdminQuery>,
) -> Response {
    let session = match require_admin(&state, &cookies) {
        Ok(s) => s,
        Err(redir) => return redir.into_response(),
    };

    let notice = if query.saved.as_deref() == Some("1") {
        Some(("ok", "Twitter 日記の設定を保存しました。".to_string()))
    } else if let Some(ref day) = query.queued {
        Some((
            "ok",
            format!(
                "{day} の日記生成をバックグラウンドキューに追加しました（並列上限 {} 件以内で自動実行されます）。",
                state.twitter_jobs.max_concurrency()
            ),
        ))
    } else if let Some(ref day) = query.already {
        Some((
            "ok",
            format!("{day} は現在すでに待機中または生成中です。"),
        ))
    } else if let Some(ref count) = query.cancelled {
        Some((
            "ok",
            format!("バックグラウンド生成キューを全停止しました（解除: {count} 件）。"),
        ))
    } else if let Some(ref count) = query.tags_queued {
        Some((
            "ok",
            format!("過去日記 {count} 件の AI タグ補完をバックグラウンドで開始しました。"),
        ))
    } else if query.memory_saved.as_deref() == Some("1") {
        Some(("ok", "ゆいの共有メモリ（非公開）を保存しました。".to_string()))
    } else if query.memory_queued.as_deref() == Some("1") {
        Some((
            "ok",
            "既存の日記から初期メモリの生成をバックグラウンドで開始しました。".to_string(),
        ))
    } else {
        query.generated.as_ref().map(|day| {
            (
                "ok",
                format!("{day} の Twitter 日記を要約・保存しました。"),
            )
        })
    };

    render_twitter_admin_page(&state, &session, notice)
}

/// `POST /_admin/twitter` — 設定を `data/twitter_config.json` へ保存する。
pub async fn post_save_twitter_config(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<TwitterConfigForm>,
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

    let handles = parse_handles_input(&form.handles);
    let cutoff_hour: u8 = match form.cutoff_hour.trim().parse::<u8>() {
        Ok(h) if h <= 23 => h,
        _ => {
            return render_twitter_admin_page(
                &state,
                &session,
                Some((
                    "error",
                    "1日の区切り時刻 (cutoff_hour) は 0〜23 の整数で指定してください。".to_string(),
                )),
            );
        }
    };

    let next = TwitterConfig {
        enabled: form.enabled.is_some(),
        handles,
        include_replies: form.include_replies.is_some(),
        include_retweets: form.include_retweets.is_some(),
        include_quotes: form.include_quotes.is_some(),
        cutoff_hour,
        openkodo_model: form.openkodo_model.trim().to_string(),
        extra_prompt: form.extra_prompt.trim().to_string(),
        memory_auto_update: form.memory_auto_update.is_some(),
    };

    if let Err(err) = state.twitter_config.save(next) {
        return render_twitter_admin_page(
            &state,
            &session,
            Some(("error", format!("設定保存に失敗しました: {err}"))),
        );
    }

    Redirect::to("/_admin/twitter?saved=1").into_response()
}

/// `POST /_admin/twitter/generate` — 指定日の Twitter 日記生成をバックグラウンドキューへ積んで即応答する。
pub async fn post_generate_twitter_day(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<TwitterGenerateForm>,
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

    let day = form.day.trim();
    match enqueue_twitter_day(Arc::clone(&state), day) {
        Ok(true) => {
            let redir = format!("/_admin/twitter?queued={}", crate::blog::url_encode(day));
            Redirect::to(&redir).into_response()
        }
        Ok(false) => {
            let redir = format!("/_admin/twitter?already={}", crate::blog::url_encode(day));
            Redirect::to(&redir).into_response()
        }
        Err(err) => {
            state.twitter_inbox.record_error(format!("{day}: {err}"));
            render_twitter_admin_page(&state, &session, Some(("error", err)))
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct ImportChunkRequest {
    pub csrf_token: String,
    #[serde(default)]
    pub source_label: Option<String>,
    pub tweets: Vec<IncomingTweet>,
}

#[derive(Serialize)]
pub struct ImportChunkResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub affected_days: Vec<String>,
}

/// `POST /_admin/twitter/import-chunk` — 管理画面でブラウザ側解析した `tweets.js` の分割バッチを受信・保存する。
/// Nginx のアップロード制限 (16MB) や 1GB VPS のメモリ圧迫を避けるため、1 リクエスト最大 200 件ずつ受け取る。
pub async fn post_import_twitter_chunk(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Json(payload): Json<ImportChunkRequest>,
) -> Response {
    let Some(session) = crate::auth::current_session(&state, &cookies) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "管理者ログインが必要です。" })),
        )
            .into_response();
    };
    if !verify_csrf(&session, &payload.csrf_token) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "CSRF トークンが一致しません。" })),
        )
            .into_response();
    }

    let cfg = state.twitter_config.get();
    if cfg.handles.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "先に「対象ハンドル」を登録・保存してから取り込んでください。"
            })),
        )
            .into_response();
    }

    let now_iso = Utc::now().with_timezone(&jst_offset()).to_rfc3339();
    let label = payload
        .source_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("archive");
    let mut valid = Vec::new();
    let mut rejected = 0usize;
    let mut days_set = BTreeSet::new();

    for raw in payload.tweets.into_iter().take(200) {
        if let Some(item) = validate_incoming_tweet(raw, &cfg, Some(label), &now_iso) {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(&item.created_at) {
                days_set.insert(
                    twitter_day_for_timestamp(parsed, cfg.cutoff_hour)
                        .format("%Y-%m-%d")
                        .to_string(),
                );
            }
            valid.push(item);
        } else {
            rejected += 1;
        }
    }

    let (accepted, duplicates) = if valid.is_empty() {
        (0, 0)
    } else {
        match state.twitter_inbox.ingest_items(valid) {
            Ok(counts) => counts,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": format!("保存に失敗しました: {err}") })),
                )
                    .into_response();
            }
        }
    };

    (
        StatusCode::OK,
        Json(ImportChunkResponse {
            accepted,
            duplicates,
            rejected,
            affected_days: days_set.into_iter().collect(),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct GenerateBatchRequest {
    pub csrf_token: String,
    #[serde(default)]
    pub days: Vec<String>,
    #[serde(default)]
    pub start_day: Option<String>,
    #[serde(default)]
    pub end_day: Option<String>,
    #[serde(default = "default_true")]
    pub skip_up_to_date: bool,
}

#[derive(Serialize)]
pub struct GenerateBatchResponse {
    pub queued: usize,
    pub skipped_already_running: usize,
    pub skipped_up_to_date: usize,
    pub skipped_empty: usize,
    pub max_concurrency: usize,
}

/// `POST /_admin/twitter/generate-batch` — 指定した日付一覧または期間 (`start_day`〜`end_day`) を生成キューへ一括投入する。
pub async fn post_generate_twitter_batch(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    Json(payload): Json<GenerateBatchRequest>,
) -> Response {
    let Some(session) = crate::auth::current_session(&state, &cookies) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "管理者ログインが必要です。" })),
        )
            .into_response();
    };
    if !verify_csrf(&session, &payload.csrf_token) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "CSRF トークンが一致しません。" })),
        )
            .into_response();
    }
    if state.twitter_env.openkodo_api_key.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "OPENKODO_API_KEY が未設定のため生成を実行できません。"
            })),
        )
            .into_response();
    }

    let start_day = payload
        .start_day
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let end_day = payload
        .end_day
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(s) = start_day
        && !is_valid_diary_date(s)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "開始日は YYYY-MM-DD 形式で指定してください。" })),
        )
            .into_response();
    }
    if let Some(e) = end_day
        && !is_valid_diary_date(e)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "終了日は YYYY-MM-DD 形式で指定してください。" })),
        )
            .into_response();
    }
    if let (Some(s), Some(e)) = (start_day, end_day)
        && s > e
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "開始日は終了日以前の日付を指定してください。" })),
        )
            .into_response();
    }

    let cfg = state.twitter_config.get();
    let inbox = state.twitter_inbox.snapshot();
    let grouped = group_tweets_by_day(&inbox.tweets, cfg.cutoff_hour);

    let candidates: BTreeSet<String> = if !payload.days.is_empty() {
        payload
            .days
            .into_iter()
            .map(|d| d.trim().to_string())
            .filter(|d| is_valid_diary_date(d))
            .filter(|d| start_day.is_none_or(|s| d.as_str() >= s))
            .filter(|d| end_day.is_none_or(|e| d.as_str() <= e))
            .collect()
    } else {
        grouped
            .keys()
            .filter(|d| start_day.is_none_or(|s| d.as_str() >= s))
            .filter(|d| end_day.is_none_or(|e| d.as_str() <= e))
            .cloned()
            .collect()
    };

    let mut queued = 0usize;
    let mut skipped_already_running = 0usize;
    let mut skipped_up_to_date = 0usize;
    let mut skipped_empty = 0usize;

    for day in candidates {
        let Some(items) = grouped.get(&day) else {
            skipped_empty += 1;
            continue;
        };
        if items.is_empty() {
            skipped_empty += 1;
            continue;
        }
        if payload.skip_up_to_date
            && inbox
                .summarized_days
                .get(&day)
                .is_some_and(|info| info.tweet_count == items.len())
        {
            skipped_up_to_date += 1;
            continue;
        }
        match enqueue_twitter_day(Arc::clone(&state), &day) {
            Ok(true) => queued += 1,
            Ok(false) => skipped_already_running += 1,
            Err(_) => skipped_empty += 1,
        }
    }

    (
        StatusCode::OK,
        Json(GenerateBatchResponse {
            queued,
            skipped_already_running,
            skipped_up_to_date,
            skipped_empty,
            max_concurrency: state.twitter_jobs.max_concurrency(),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct CancelAllJobsForm {
    csrf_token: String,
}

/// `POST /_admin/twitter/cancel-all` — 待機中・実行中の Twitter 日記生成キューをすべて停止する。
pub async fn post_cancel_all_twitter_jobs(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<CancelAllJobsForm>,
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

    let cleared = state.twitter_jobs.cancel_all();
    Redirect::to(&format!("/_admin/twitter?cancelled={cleared}")).into_response()
}

fn collect_twitter_diary_files_for_tagging(
    content_dir: &Path,
    configured_handles: &[String],
    include_already_tagged: bool,
) -> Vec<PathBuf> {
    let twitter_dir = content_dir.join("twitter");
    let Ok(entries) = fs::read_dir(&twitter_dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_diary_date(stem) {
            continue;
        }
        if include_already_tagged {
            files.push(path);
        } else if let Ok(md) = fs::read_to_string(&path)
            && diary_needs_ai_tags(&md, configured_handles)
        {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn collect_twitter_diary_files_missing_tags(
    content_dir: &Path,
    configured_handles: &[String],
) -> Vec<PathBuf> {
    collect_twitter_diary_files_for_tagging(content_dir, configured_handles, false)
}

async fn request_openkodo_tags_for_diary(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
    model: &str,
    title: &str,
    prose: &str,
    existing_tags_text: &str,
) -> Result<Vec<String>, String> {
    let endpoint = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let system = "あなたは日記のタグ付け担当です。\n\
        与えられた日記のタイトルと本文から、その日に実際に主役だった具体的な話題を表す自然な日本語の短いタグを **3〜4 個** 選んでください。\n\
        ルール:\n\
        - 1 行で `TAGS: タグ1, タグ2, タグ3` の形式だけ出力する\n\
        - `#` や `twitter-diary`、アカウント名、括弧は入れない\n\
        - **思考手順**: ①まず既存タグ一覧を見ずに本文固有の話題から 3〜4 個決め、②既存タグ一覧が与えられている場合のみ、同じ意味の表記ゆれ（例: `Rust言語`→`Rust`、`大学`→`大学生活`、`艦隊これくしょん`→`艦これ`）を統一する目的で寄せる\n\
        - 本文の主役ではない話題を無理に既存タグへ当てはめないこと\n\
        - **重要**: 語り手が妹（ゆい）でお兄ちゃんの話をする形式なだけなので、「家族」「兄妹」「兄弟」「妹」「日常」「日記」「雑談」「観察日記」は絶対に付けない（実際に両親や実家が主役の日だけ「家族」可）\n\
        - 「昼夜逆転」「睡眠」「夜更かし」なども、本当にその日のメイン話題だった時だけ付けること（ちょっと夜遅い程度で毎回付けない）";
    let existing_section = if existing_tags_text.trim().is_empty() {
        String::new()
    } else {
        format!("参考: 既存タグ一覧（表記ゆれ統一のみ・無理に流用しない）:\n{existing_tags_text}\n\n")
    };
    let user = format!(
        "{existing_section}タイトル: {title}\n本文:\n{}",
        truncate_chars(prose, 1200)
    );
    let payload = serde_json::json!({
        "model": model,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": user }
        ],
        "temperature": 0.45,
        "max_tokens": 1024,
        "reasoning_effort": "none"
    });

    let resp = client
        .post(&endpoint)
        .bearer_auth(api_key)
        .timeout(StdDuration::from_secs(60))
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("通信失敗: {e}"))?;
    let status = resp.status();
    let raw_text = resp.text().await.map_err(|e| format!("読込失敗: {e}"))?;
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    let parsed: OpenKodoChatResponse =
        serde_json::from_str(&raw_text).map_err(|e| format!("JSON 解析失敗: {e}"))?;
    let content = parsed
        .choices
        .and_then(|mut c| c.pop())
        .and_then(|c| c.message)
        .and_then(|m| m.content)
        .and_then(|v| extract_openkodo_content(&v))
        .ok_or_else(|| "空の応答".to_string())?;
    let cleaned = strip_think_blocks(&content);
    let line = cleaned
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let body = line
        .strip_prefix("TAGS:")
        .or_else(|| line.strip_prefix("TAGS："))
        .or_else(|| line.strip_prefix("tags:"))
        .or_else(|| line.strip_prefix("タグ:"))
        .or_else(|| line.strip_prefix("タグ："))
        .unwrap_or(line);
    let tags = sanitize_ai_tags(body);
    if tags.is_empty() {
        return Err("有効なタグが抽出できませんでした".to_string());
    }
    Ok(tags)
}

/// 2 パス再タグ付けの Pass 2: 全件から独立抽出した生タグの表記ゆれ・同義語だけを 1 回の AI 呼び出しで統合する。
async fn request_openkodo_tag_merge_map(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
    model: &str,
    raw_counts: &HashMap<String, (String, usize)>,
) -> Result<HashMap<String, String>, String> {
    let mut entries: Vec<(&str, usize)> = raw_counts
        .values()
        .map(|(name, cnt)| (name.as_str(), *cnt))
        .collect();
    if entries.len() <= 1 {
        return Ok(HashMap::new());
    }
    entries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    let list_text = entries
        .into_iter()
        .take(300)
        .map(|(name, cnt)| format!("- {name} ({cnt})"))
        .collect::<Vec<_>>()
        .join("\n");

    let endpoint = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let system = "あなたはブログのタグ名寄せ・表記ゆれ整理係です。\n\
        与えられたタグ一覧（出現件数付き）を見て、**同じ意味・表記ゆれ・ほぼ同じ話題** だけを 1 つの標準タグへ寄せる JSON 対応表を作ってください。\n\
        ルール:\n\
        - 変更が必要なタグだけ `{ \"map\": { \"元タグ\": \"標準タグ\" } }` の JSON 形式で出力する\n\
        - 変更不要なタグ（固有のゲーム名・イベント・食べ物・技術名など）は出力しない\n\
        - 意味の違う話題を無理やり 1 つの広いタグに統合しないこと（多様性を残す！）\n\
        - 語り口の枠組みだけのメタタグ（`兄妹`, `兄弟`, `妹`, `日常`, `日記`, `雑談`, `観察日記` 等）は値を `\"\"`（空文字＝削除）にする\n\
        - JSON のみ出力し、説明文は書かない";
    let payload = serde_json::json!({
        "model": model,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": format!("【タグ一覧】\n{list_text}") }
        ],
        "temperature": 0.2,
        "max_tokens": 4096,
        "reasoning_effort": "none",
        "response_format": { "type": "json_object" }
    });

    let resp = client
        .post(&endpoint)
        .bearer_auth(api_key)
        .timeout(StdDuration::from_secs(90))
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("通信失敗: {e}"))?;
    let status = resp.status();
    let raw_text = resp.text().await.map_err(|e| format!("読込失敗: {e}"))?;
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    let parsed: OpenKodoChatResponse =
        serde_json::from_str(&raw_text).map_err(|e| format!("JSON 解析失敗: {e}"))?;
    let content = parsed
        .choices
        .and_then(|mut c| c.pop())
        .and_then(|c| c.message)
        .and_then(|m| m.content)
        .and_then(|v| extract_openkodo_content(&v))
        .ok_or_else(|| "空の応答".to_string())?;
    let cleaned = strip_think_blocks(&content);
    let cleaned = cleaned
        .trim()
        .strip_prefix("```json")
        .or_else(|| cleaned.trim().strip_prefix("```"))
        .map(|s| s.trim().strip_suffix("```").unwrap_or(s).trim())
        .unwrap_or(cleaned.trim());
    let val: serde_json::Value =
        serde_json::from_str(cleaned).map_err(|e| format!("名寄せ JSON 解析失敗: {e}"))?;
    let mut map = HashMap::new();
    if let Some(obj) = val.get("map").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            let Some(target) = v.as_str() else {
                continue;
            };
            let clean_k = k.trim().to_lowercase();
            let clean_v = target
                .trim()
                .trim_start_matches('#')
                .replace("<!--", "")
                .replace("-->", "")
                .replace(['\r', '\n', '\t', '<', '>', '{', '}'], "")
                .trim()
                .to_string();
            if !clean_k.is_empty() {
                map.insert(clean_k, truncate_chars(&clean_v, 20));
            }
        }
    }
    Ok(map)
}

fn apply_tag_merge_map(tags: &[String], merge_map: &HashMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tag in tags {
        let mapped = merge_map
            .get(&tag.to_lowercase())
            .map(String::as_str)
            .unwrap_or(tag.as_str())
            .trim();
        if mapped.is_empty()
            || mapped.eq_ignore_ascii_case("twitter-diary")
            || is_empty_memory_marker(mapped)
            || is_framing_artifact_tag(mapped)
        {
            continue;
        }
        if seen.insert(mapped.to_lowercase()) {
            out.push(mapped.to_string());
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

#[derive(Deserialize)]
pub struct BackfillTagsForm {
    csrf_token: String,
    #[serde(default)]
    force: Option<String>,
}

/// `POST /_admin/twitter/backfill-tags` —
/// - `force=false`: 未付与日記だけ、件数なしの辞書順既存タグ一覧を参考にしつつトピック優先で補完。
/// - `force=true`: バイアスを避ける 2 パス方式（Pass 1: 既存タグ非参照で全件独立抽出 → Pass 2: 1 回の名寄せ API で表記ゆれのみ統合）。
pub async fn post_backfill_twitter_tags(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<BackfillTagsForm>,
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
    if state.twitter_env.openkodo_api_key.is_none() {
        return render_twitter_admin_page(
            &state,
            &session,
            Some((
                "error",
                "OPENKODO_API_KEY が未設定のためタグ生成できません。".to_string(),
            )),
        );
    }

    let force = form.force.is_some();
    let cfg = state.twitter_config.get();
    let targets = collect_twitter_diary_files_for_tagging(&state.content_dir, &cfg.handles, force);
    if targets.is_empty() {
        return Redirect::to("/_admin/twitter?tags_queued=0").into_response();
    }
    let Some(epoch) = state
        .twitter_jobs
        .try_claim(TAG_BACKFILL_JOB_KEY, TwitterJobState::Running)
    else {
        return render_twitter_admin_page(
            &state,
            &session,
            Some(("ok", "過去日記のタグ補完はすでに実行中です。".to_string())),
        );
    };

    let count = targets.len();
    let mut cancel_rx = state.twitter_jobs.subscribe_cancel();
    let task_state = Arc::clone(&state);
    let configured_handles = cfg.handles.clone();
    tokio::spawn(async move {
        let _guard = JobActiveGuard {
            state: Arc::clone(&task_state),
            day: TAG_BACKFILL_JOB_KEY.to_string(),
            epoch,
        };
        let Some(api_key) = task_state.twitter_env.openkodo_api_key.as_deref() else {
            return;
        };
        let model = task_state.twitter_config.get().openkodo_model;
        let base_url = task_state.twitter_env.openkodo_base_url.clone();
        let client = task_state.twitter_jobs.client().clone();

        if force {
            // Pass 1: 既存タグを一切見せずに各日の固有トピックを独立抽出する（初期バイアス防止）
            let mut extracted: Vec<(PathBuf, String, Vec<String>)> = Vec::new();
            let mut raw_counts: HashMap<String, (String, usize)> = HashMap::new();
            for path in targets {
                if task_state.twitter_jobs.current_epoch() != epoch {
                    return;
                }
                let Ok(md) = fs::read_to_string(&path) else {
                    continue;
                };
                let title = extract_title(&md).unwrap_or_default();
                let prose = extract_twitter_diary_prose_full(&md);
                if prose.is_empty() {
                    continue;
                }
                let _permit = tokio::select! {
                    _ = cancel_rx.changed() => return,
                    res = task_state.twitter_jobs.semaphore.acquire() => match res {
                        Ok(p) => p,
                        Err(_) => return,
                    }
                };
                let res = tokio::select! {
                    _ = cancel_rx.changed() => return,
                    r = request_openkodo_tags_for_diary(&client, &base_url, api_key, &model, &title, &prose, "") => r,
                };
                match res {
                    Ok(tags) => {
                        record_tags_into_counts(&mut raw_counts, &tags);
                        extracted.push((path, md, tags));
                    }
                    Err(err) => {
                        eprintln!("[twitter-diary] tag pass1 failed {:?}: {err}", path);
                    }
                }
            }
            if task_state.twitter_jobs.current_epoch() != epoch || extracted.is_empty() {
                return;
            }
            // Pass 2: 集まった生タグを 1 回の名寄せ呼び出しで表記ゆれだけ統合する（失敗時は Pass 1 の生タグをそのまま採用）
            let merge_map = {
                let _permit = tokio::select! {
                    _ = cancel_rx.changed() => return,
                    res = task_state.twitter_jobs.semaphore.acquire() => match res {
                        Ok(p) => p,
                        Err(_) => return,
                    }
                };
                let res = tokio::select! {
                    _ = cancel_rx.changed() => return,
                    r = request_openkodo_tag_merge_map(&client, &base_url, api_key, &model, &raw_counts) => r,
                };
                match res {
                    Ok(m) => m,
                    Err(err) => {
                        eprintln!("[twitter-diary] tag merge pass2 failed (keeping raw tags): {err}");
                        HashMap::new()
                    }
                }
            };
            for (path, md, raw_tags) in extracted {
                let final_tags = apply_tag_merge_map(&raw_tags, &merge_map);
                let updated = replace_ai_tags_in_diary_markdown(&md, &final_tags);
                if let Err(err) = write_atomic(&path, updated.as_bytes()) {
                    eprintln!("[twitter-diary] tag backfill write failed {:?}: {err}", path);
                }
            }
        } else {
            let mut running_counts =
                collect_twitter_tag_counts_map(&task_state.content_dir, &configured_handles);
            for path in targets {
                if task_state.twitter_jobs.current_epoch() != epoch {
                    break;
                }
                let Ok(md) = fs::read_to_string(&path) else {
                    continue;
                };
                let title = extract_title(&md).unwrap_or_default();
                let prose = extract_twitter_diary_prose_full(&md);
                if prose.is_empty() {
                    continue;
                }
                let existing_tags_text = format_existing_tags_prompt_list(&running_counts);
                let _permit = tokio::select! {
                    _ = cancel_rx.changed() => break,
                    res = task_state.twitter_jobs.semaphore.acquire() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let res = tokio::select! {
                    _ = cancel_rx.changed() => break,
                    r = request_openkodo_tags_for_diary(&client, &base_url, api_key, &model, &title, &prose, &existing_tags_text) => r,
                };
                match res {
                    Ok(tags) => {
                        record_tags_into_counts(&mut running_counts, &tags);
                        let updated = merge_tags_into_diary_markdown(&md, &configured_handles, &tags);
                        if let Err(err) = write_atomic(&path, updated.as_bytes()) {
                            eprintln!("[twitter-diary] tag backfill write failed {:?}: {err}", path);
                        }
                    }
                    Err(err) => {
                        eprintln!("[twitter-diary] tag backfill failed {:?}: {err}", path);
                    }
                }
            }
        }
    });

    Redirect::to(&format!("/_admin/twitter?tags_queued={count}")).into_response()
}

#[derive(Deserialize)]
pub struct SaveTwitterMemoryForm {
    csrf_token: String,
    #[serde(default)]
    content: String,
}

/// `POST /_admin/twitter/memory` — 非公開の共有メモリを手動で保存・編集する。
pub async fn post_save_twitter_memory(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<SaveTwitterMemoryForm>,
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

    if let Err(err) = state
        .twitter_memory
        .save(&form.content, Some("管理画面から手動保存".to_string()))
    {
        return render_twitter_admin_page(
            &state,
            &session,
            Some(("error", format!("メモリの保存に失敗しました: {err}"))),
        );
    }
    Redirect::to("/_admin/twitter?memory_saved=1").into_response()
}

fn collect_memory_corpus(content_dir: &Path) -> String {
    let mut sections = Vec::new();
    let mut total_chars = 0usize;
    let budget = 18_000usize;

    let mut add_dir = |subdir: &str, max_files: usize, per_file_chars: usize, label: &str| {
        let dir = content_dir.join(subdir);
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem == "index" {
                continue;
            }
            files.push((stem.to_string(), path));
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (stem, path) in files.into_iter().take(max_files) {
            if total_chars >= budget {
                break;
            }
            let Ok(md) = fs::read_to_string(&path) else {
                continue;
            };
            let title = extract_title(&md).unwrap_or_else(|| stem.clone());
            let body = if subdir == "twitter" {
                extract_twitter_diary_prose_full(&md)
            } else {
                clean_regular_diary_excerpt(&md)
            };
            if body.is_empty() {
                continue;
            }
            let excerpt = truncate_chars(&body, per_file_chars);
            let block = format!("[{label} {stem}] {title}\n{excerpt}\n");
            total_chars += block.chars().count();
            sections.push(block);
        }
    };

    add_dir("diary", 20, 450, "通常日記");
    add_dir("twitter", 60, 260, "Twitter日記");
    sections.join("\n")
}

/// `POST /_admin/twitter/memory/init` — 今ある日記（通常日記＋Twitter 日記）から非公開の初期メモリを生成する。
pub async fn post_init_twitter_memory(
    State(state): State<Arc<AppState>>,
    cookies: Cookies,
    axum::extract::Form(form): axum::extract::Form<CancelAllJobsForm>,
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
    if state.twitter_env.openkodo_api_key.is_none() {
        return render_twitter_admin_page(
            &state,
            &session,
            Some((
                "error",
                "OPENKODO_API_KEY が未設定のためメモリ生成できません。".to_string(),
            )),
        );
    }

    let corpus = collect_memory_corpus(&state.content_dir);
    if corpus.trim().is_empty() {
        return render_twitter_admin_page(
            &state,
            &session,
            Some((
                "error",
                "学習元にできる既存の日記がまだありません。".to_string(),
            )),
        );
    }
    let Some(epoch) = state
        .twitter_jobs
        .try_claim(MEMORY_INIT_JOB_KEY, TwitterJobState::Running)
    else {
        return render_twitter_admin_page(
            &state,
            &session,
            Some(("ok", "初期メモリの生成はすでに実行中です。".to_string())),
        );
    };

    let mut cancel_rx = state.twitter_jobs.subscribe_cancel();
    let task_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _guard = JobActiveGuard {
            state: Arc::clone(&task_state),
            day: MEMORY_INIT_JOB_KEY.to_string(),
            epoch,
        };
        let Some(api_key) = task_state.twitter_env.openkodo_api_key.as_deref() else {
            return;
        };
        let model = task_state.twitter_config.get().openkodo_model;
        let endpoint = format!(
            "{}/chat/completions",
            task_state.twitter_env.openkodo_base_url.trim_end_matches('/')
        );
        let system = "あなたは『結衣（ゆい）』の記憶ノート整理係です。\n\
            与えられた過去の日記（通常日記・Twitter 日記）から、今後の日記や返信で覚えておくと自然な「お兄ちゃんについての恒久的な情報（非公開）」だけを箇条書きで簡潔にまとめてください。\n\
            ルール:\n\
            - 天気やその日限りの細かい出来事ではなく、継続的な特徴（性格・生活リズム・大学や技術分野・よく遊ぶゲーム・好きな食べ物・口癖・よく出てくる場所や話題など）に絞る\n\
            - 書かれていないことは絶対に推測・捏造しない\n\
            - 1 行につき `- ` から始まる箇条書きで、合計 1,500 文字以内に収める\n\
            - 前置きや説明は書かず箇条書きだけ出力する";
        let payload = serde_json::json!({
            "model": model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": format!("【既存の日記】\n{corpus}") }
            ],
            "temperature": 0.3,
            "max_tokens": 4096
        });

        let _permit = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = task_state.twitter_jobs.semaphore.acquire() => match res {
                Ok(p) => p,
                Err(_) => return,
            }
        };
        let resp = tokio::select! {
            _ = cancel_rx.changed() => return,
            r = task_state.twitter_jobs.client().post(&endpoint).bearer_auth(api_key).timeout(StdDuration::from_secs(120)).json(&payload).send() => r,
        };
        let Ok(resp) = resp else {
            eprintln!("[twitter-diary] memory init request failed");
            return;
        };
        if !resp.status().is_success() {
            eprintln!("[twitter-diary] memory init HTTP {}", resp.status());
            return;
        }
        let Ok(raw_text) = resp.text().await else {
            return;
        };
        let Ok(parsed) = serde_json::from_str::<OpenKodoChatResponse>(&raw_text) else {
            return;
        };
        let Some(content) = parsed
            .choices
            .and_then(|mut c| c.pop())
            .and_then(|c| c.message)
            .and_then(|m| m.content)
            .and_then(|v| extract_openkodo_content(&v))
        else {
            eprintln!("[twitter-diary] memory init returned empty content");
            return;
        };
        let cleaned = strip_think_blocks(&content).trim().to_string();
        if !cleaned.is_empty() {
            let _ = task_state
                .twitter_memory
                .save(&cleaned, Some("既存日記から初期生成".to_string()));
        }
    });

    Redirect::to("/_admin/twitter?memory_queued=1").into_response()
}

fn render_twitter_admin_page(
    state: &AppState,
    session: &AdminSession,
    notice: Option<(&str, String)>,
) -> Response {
    let cfg = state.twitter_config.get();
    let inbox = state.twitter_inbox.snapshot();
    let active_jobs = state.twitter_jobs.snapshot_active();
    let now = Utc::now();
    let active_day = current_twitter_day(now, cfg.cutoff_hour);
    let grouped = group_tweets_by_day(&inbox.tweets, cfg.cutoff_hour);

    let mut body = String::from(
        "<div class=\"entry\">\n\
         <h2>Twitter 日記管理</h2>\n\
         <p><a href=\"/twitter/\">公開中の Twitter 日記一覧を見る</a></p>\n",
    );

    if let Some((kind, msg)) = notice {
        let cls = if kind == "ok" { "notice" } else { "notice error" };
        body.push_str(&format!("<div class=\"{cls}\">{}</div>\n", escape_html(&msg)));
    }

    if let Some(ref err) = inbox.last_error {
        body.push_str(&format!(
            "<div class=\"notice error\">直近の自動要約エラー: {}</div>\n",
            escape_html(err)
        ));
    }

    let api_token_status = if state.twitter_env.api_token.is_some() {
        "<strong>設定済み</strong>"
    } else {
        "<strong>未設定</strong>（<code>ISWT_API_TOKEN</code> を設定すると拡張機能 API が有効になります）"
    };
    let openkodo_status = if state.twitter_env.openkodo_api_key.is_some() {
        "<strong>設定済み</strong>"
    } else {
        "<strong>未設定</strong>（<code>OPENKODO_API_KEY</code> を設定すると自動要約が有効になります）"
    };

    body.push_str(&format!(
        "<h3>接続・環境変数ステータス</h3>\n\
         <ul>\n\
           <li>拡張機能 API トークン (<code>ISWT_API_TOKEN</code>): {api_token_status}</li>\n\
           <li>OpenKodo API キー (<code>OPENKODO_API_KEY</code>): {openkodo_status}</li>\n\
           <li>OpenKodo Base URL: <code>{}</code></li>\n\
           <li>OpenKodo 同時実行制限: 最大 <strong>{}</strong> 並列（プラン上限保護）</li>\n\
           <li>現在の集計対象日 (JST {:02}:00 区切り): <code>{}</code></li>\n\
         </ul>\n",
        escape_html(&state.twitter_env.openkodo_base_url),
        state.twitter_jobs.max_concurrency(),
        cfg.cutoff_hour,
        active_day.format("%Y-%m-%d"),
    ));

    let enabled_checked = if cfg.enabled { " checked" } else { "" };
    let quotes_checked = if cfg.include_quotes { " checked" } else { "" };
    let replies_checked = if cfg.include_replies { " checked" } else { "" };
    let retweets_checked = if cfg.include_retweets { " checked" } else { "" };
    let memory_auto_checked = if cfg.memory_auto_update { " checked" } else { "" };
    let handles_text = cfg.handles.join(", ");
    let memory = state.twitter_memory.get();
    let tagless_count = collect_twitter_diary_files_missing_tags(&state.content_dir, &cfg.handles).len();

    body.push_str(&format!(
        "<h3>収集・まとめ設定（拡張機能へ自動同期）</h3>\n\
         <form class=\"cms-form\" method=\"post\" action=\"/_admin/twitter\">\n\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
         <p><label class=\"check-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{enabled_checked}> Twitter 日記の収集・自動生成を有効にする</label></p>\n\
         <p><label for=\"tw-handles\">対象ハンドル（<code>@</code> なし・カンマ区切り）:</label><br>\n\
         <input id=\"tw-handles\" type=\"text\" name=\"handles\" size=\"56\" value=\"{}\"></p>\n\
         <p>\n\
           <label class=\"check-label\"><input type=\"checkbox\" name=\"include_quotes\" value=\"1\"{quotes_checked}> 引用ツイート（引用元の本文/リンク）を含める</label><br>\n\
           <label class=\"check-label\"><input type=\"checkbox\" name=\"include_replies\" value=\"1\"{replies_checked}> リプライを含める</label><br>\n\
           <label class=\"check-label\"><input type=\"checkbox\" name=\"include_retweets\" value=\"1\"{retweets_checked}> リポスト (RT) を含める</label><br>\n\
           <label class=\"check-label\"><input type=\"checkbox\" name=\"memory_auto_update\" value=\"1\"{memory_auto_checked}> 日記生成時に共有メモリ（非公開）を自動で追記更新する</label>\n\
         </p>\n\
         <p><label for=\"tw-cutoff\">1日の区切り時刻（JST・0〜23 時）:</label><br>\n\
         <input id=\"tw-cutoff\" type=\"number\" name=\"cutoff_hour\" min=\"0\" max=\"23\" value=\"{}\"> 時 \
         <small>（例: 7 時なら 当日 07:00 〜 翌日 06:59 JST を 1 日分として集計）</small></p>\n\
         <p><label for=\"tw-model\">OpenKodo モデル名:</label><br>\n\
         <input id=\"tw-model\" type=\"text\" name=\"openkodo_model\" size=\"40\" value=\"{}\"></p>\n\
         <p><label for=\"tw-prompt\">追加プロンプト（任意）:</label><br>\n\
         <textarea id=\"tw-prompt\" name=\"extra_prompt\" rows=\"3\" cols=\"56\">{}</textarea></p>\n\
         <p><input type=\"submit\" value=\"設定を保存する\"></p>\n\
         </form>\n",
        escape_html(&session.csrf_token),
        escape_html(&handles_text),
        cfg.cutoff_hour,
        escape_html(&cfg.openkodo_model),
        escape_html(&cfg.extra_prompt),
    ));

    let memory_meta = match (memory.updated_at.as_deref(), memory.source_note.as_deref()) {
        (Some(ts), Some(note)) => format!("最終更新: {}（{}）", escape_html(ts), escape_html(note)),
        (Some(ts), None) => format!("最終更新: {}", escape_html(ts)),
        _ => "まだ未作成です（「既存の日記から初期メモリを生成」を押すと作成できます）".to_string(),
    };
    let total_diary_count =
        collect_twitter_diary_files_for_tagging(&state.content_dir, &cfg.handles, true).len();
    body.push_str(&format!(
        "<h3>ゆいの共有メモリ（非公開・日記＆自動返信で参照）</h3>\n\
         <form class=\"cms-form\" method=\"post\" action=\"/_admin/twitter/memory\">\n\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
         <p><small>※ <code>data/twitter_memory.json</code> に非公開で保存され、サイト上には公開されません。最大 {MAX_MEMORY_CHARS} 文字。コメント欄からは書き換えられません。</small><br>\n\
         <small>{memory_meta}</small></p>\n\
         <p><textarea id=\"tw-memory\" name=\"content\" rows=\"8\" cols=\"64\" maxlength=\"{MAX_MEMORY_CHARS}\" placeholder=\"- よく遊ぶゲーム: ...\">{}</textarea></p>\n\
         <p><input type=\"submit\" value=\"メモリを保存\"></p>\n\
         </form>\n\
         <form class=\"cms-form\" method=\"post\" action=\"/_admin/twitter/memory/init\" onsubmit=\"return confirm('既存の日記から初期メモリを生成して上書きしますか？');\">\n\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
         <p><button type=\"submit\">既存の日記から初期メモリを生成（/再生成）</button></p>\n\
         </form>\n\
         <h3>過去日記の AI タグ補完</h3>\n\
         <form class=\"cms-form\" method=\"post\" action=\"/_admin/twitter/backfill-tags\">\n\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
         <p>AI タグ未付与の過去 Twitter 日記: <strong>{tagless_count}</strong> / 全 {total_diary_count} 件</p>\n\
         <p><label class=\"check-label\"><input type=\"checkbox\" name=\"force\" value=\"1\"> 既にある AI タグも 2 パス方式で付け直す（全件再タグ付け・初期バイアスなし）</label></p>\n\
         <p><button type=\"submit\"{}>タグ付けを実行（テキストのみ・軽量）</button><br>\n\
         <small>※ 全件再タグ付けは「①既存タグを見ずに各日の固有タグを独立抽出 → ②1 回の名寄せで表記ゆれのみ統合」します。通常の未付与補完・毎日生成では件数を隠した辞書順タグ一覧（上位 {MAX_EXISTING_TAGS_PROMPT} 個）を表記ゆれ統一用にだけ参照します。</small></p>\n\
         </form>\n",
        escape_html(&session.csrf_token),
        escape_html(&memory.content),
        escape_html(&session.csrf_token),
        escape_html(&session.csrf_token),
        if total_diary_count == 0 { " disabled" } else { "" },
    ));

    body.push_str(&format!(
        "<section id=\"tw-archive-importer\" class=\"cms-form\" \
         data-csrf=\"{}\" data-cutoff-hour=\"{}\" data-include-replies=\"{}\" \
         data-include-retweets=\"{}\" data-include-quotes=\"{}\" data-handles=\"{}\" \
         data-max-concurrency=\"{}\" data-has-openkodo=\"{}\">\n\
         <h3>アーカイブ（<code>tweets.js</code>）一括インポート・期間指定生成</h3>\n\
         <p><small>※ X 公式データアーカイブの <code>data/tweets.js</code> をブラウザ内で解析し、150 件ずつ分割送信します（Nginx 16MB 制限を回避）。事前に上の「対象ハンドル」へ対象アカウントを登録して保存してください。引用ツイートはリンク URL のみ、画像は <code>media_url_https</code> を利用します。</small></p>\n\
         <div id=\"tw-imp-rows\">\n\
           <p class=\"tw-imp-row\">ハンドル: <input type=\"text\" class=\"tw-imp-handle\" size=\"18\" placeholder=\"例: account_a\"> \
           <code>tweets.js</code>: <input type=\"file\" class=\"tw-imp-file\" accept=\".js,.json\"> \
           <small class=\"tw-imp-file-status\">未選択</small></p>\n\
           <p class=\"tw-imp-row\">ハンドル: <input type=\"text\" class=\"tw-imp-handle\" size=\"18\" placeholder=\"例: account_b\"> \
           <code>tweets.js</code>: <input type=\"file\" class=\"tw-imp-file\" accept=\".js,.json\"> \
           <small class=\"tw-imp-file-status\">未選択</small></p>\n\
         </div>\n\
         <p><button type=\"button\" id=\"tw-imp-add-row\">ファイル行を追加</button></p>\n\
         <p>期間（JST {:02}:00 区切り・空欄なら全期間）: \
         <input id=\"tw-imp-start\" type=\"date\"> 〜 <input id=\"tw-imp-end\" type=\"date\"></p>\n\
         <p>\n\
           <label class=\"check-label\"><input type=\"checkbox\" id=\"tw-imp-enqueue\" checked> 取り込み後、対象期間の日記をそのまま生成キューへ入れる（最大 {} 並列）</label><br>\n\
           <label class=\"check-label\"><input type=\"checkbox\" id=\"tw-imp-skip-done\" checked> 同じ件数で生成済みの日はスキップする</label>\n\
         </p>\n\
         <p>\n\
           <button type=\"button\" id=\"tw-imp-run\">取り込んで期間生成を実行</button> \
           <button type=\"button\" id=\"tw-imp-gen-only\">取り込み済みデータから期間生成のみ実行</button>\n\
         </p>\n\
         <div id=\"tw-imp-preview\" class=\"notice\" hidden></div>\n\
         <div id=\"tw-imp-status\" class=\"notice\" hidden></div>\n\
         </section>\n",
        escape_html(&session.csrf_token),
        cfg.cutoff_hour,
        if cfg.include_replies { "1" } else { "0" },
        if cfg.include_retweets { "1" } else { "0" },
        if cfg.include_quotes { "1" } else { "0" },
        escape_html(&cfg.handles.join(",")),
        state.twitter_jobs.max_concurrency(),
        if state.twitter_env.openkodo_api_key.is_some() { "1" } else { "0" },
        cfg.cutoff_hour,
        state.twitter_jobs.max_concurrency(),
    ));
    body.push_str(
        r#"<script>
(function () {
	var box = document.getElementById("tw-archive-importer");
	if (!box) return;
	var csrf = box.getAttribute("data-csrf") || "";
	var cutoffHour = parseInt(box.getAttribute("data-cutoff-hour") || "7", 10);
	var includeReplies = box.getAttribute("data-include-replies") === "1";
	var includeRetweets = box.getAttribute("data-include-retweets") === "1";
	var includeQuotes = box.getAttribute("data-include-quotes") === "1";
	var allowedHandles = (box.getAttribute("data-handles") || "")
		.split(",")
		.map(function (s) { return s.trim().toLowerCase(); })
		.filter(Boolean);
	var hasOpenKodo = box.getAttribute("data-has-openkodo") === "1";

	var rowsEl = document.getElementById("tw-imp-rows");
	var addRowBtn = document.getElementById("tw-imp-add-row");
	var startEl = document.getElementById("tw-imp-start");
	var endEl = document.getElementById("tw-imp-end");
	var enqueueEl = document.getElementById("tw-imp-enqueue");
	var skipDoneEl = document.getElementById("tw-imp-skip-done");
	var runBtn = document.getElementById("tw-imp-run");
	var genOnlyBtn = document.getElementById("tw-imp-gen-only");
	var previewEl = document.getElementById("tw-imp-preview");
	var statusEl = document.getElementById("tw-imp-status");

	var parsedByRow = new WeakMap();

	function setNotice(el, msg, isErr) {
		if (!el) return;
		el.textContent = msg;
		el.className = isErr ? "notice error" : "notice";
		el.hidden = false;
	}
	function decodeHtmlEntities(s) {
		return s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
	}
	function jstDay(dateObj) {
		var shifted = new Date(dateObj.getTime() + (9 - cutoffHour) * 3600000);
		return shifted.toISOString().slice(0, 10);
	}
	function parseTweetsJs(raw) {
		var idx = raw.indexOf("[");
		if (idx < 0) throw new Error("配列 '[' が見つかりません");
		var arr = JSON.parse(raw.slice(idx).trim());
		if (!Array.isArray(arr)) throw new Error("JSON 配列ではありません");
		var out = [];
		for (var i = 0; i < arr.length; i++) {
			var t = arr[i] && arr[i].tweet ? arr[i].tweet : arr[i];
			if (!t) continue;
			var id = String(t.id_str || t.id || "").trim();
			if (!/^\d+$/.test(id)) continue;
			var dt = new Date(t.created_at || "");
			if (isNaN(dt.getTime())) continue;
			var fullText = String(t.full_text || "");
			var isRt = fullText.indexOf("RT @") === 0 || Boolean(t.retweeted_status);
			var isReply = Boolean(t.in_reply_to_status_id_str || t.in_reply_to_user_id_str);
			if (isRt && !includeRetweets) continue;
			if (isReply && !includeReplies) continue;

			var mediaList = (t.extended_entities && t.extended_entities.media) || (t.entities && t.entities.media) || [];
			var mediaUrls = [];
			var mediaSeen = Object.create(null);
			for (var m = 0; m < mediaList.length; m++) {
				var item = mediaList[m];
				if (!item) continue;
				if (item.url) fullText = fullText.split(item.url).join("");
				var mu = String(item.media_url_https || "");
				if (mu.indexOf("https://") === 0 && !mediaSeen[mu]) {
					mediaSeen[mu] = true;
					mediaUrls.push(mu);
				}
			}

			var urls = (t.entities && t.entities.urls) || [];
			var isQuote = false;
			var quotedAuthor = null;
			var quotedUrl = null;
			for (var u = 0; u < urls.length; u++) {
				var ue = urls[u];
				if (!ue) continue;
				var expanded = String(ue.expanded_url || "");
				if (ue.url && expanded) fullText = fullText.split(ue.url).join(expanded);
				var qm = expanded.match(/^https?:\/\/(?:twitter|x)\.com\/([^\/]+)\/status\/(\d+)/i);
				if (includeQuotes && qm && qm[2] !== id && !isQuote) {
					isQuote = true;
					quotedUrl = expanded;
					if (qm[1].toLowerCase() !== "i") quotedAuthor = qm[1];
				}
			}

			var cleanedText = decodeHtmlEntities(fullText).replace(/[ \t]+$/gm, "").trim();
			if (!cleanedText && !isQuote && mediaUrls.length === 0) continue;

			out.push({
				id: id,
				created_at: dt.toISOString(),
				day: jstDay(dt),
				text: cleanedText,
				is_reply: isReply,
				is_retweet: isRt,
				is_quote: isQuote,
				quoted_author: quotedAuthor,
				quoted_text: null,
				quoted_url: quotedUrl,
				media_urls: mediaUrls
			});
		}
		return out;
	}
	function collectSelected() {
		var rows = rowsEl.querySelectorAll(".tw-imp-row");
		var startDay = startEl.value.trim();
		var endDay = endEl.value.trim();
		var items = [];
		var days = Object.create(null);
		var missingHandles = [];
		var unregistered = Object.create(null);
		var seenIds = Object.create(null);
		for (var i = 0; i < rows.length; i++) {
			var row = rows[i];
			var parsed = parsedByRow.get(row);
			if (!parsed || !parsed.length) continue;
			var handle = (row.querySelector(".tw-imp-handle").value || "").trim().replace(/^@+/, "");
			if (!handle) {
				missingHandles.push(i + 1);
				continue;
			}
			if (allowedHandles.indexOf(handle.toLowerCase()) < 0) unregistered[handle] = true;
			for (var j = 0; j < parsed.length; j++) {
				var tw = parsed[j];
				if (seenIds[tw.id]) continue;
				if (startDay && tw.day < startDay) continue;
				if (endDay && tw.day > endDay) continue;
				seenIds[tw.id] = true;
				days[tw.day] = true;
				items.push({
					id: tw.id,
					handle: handle,
					text: tw.text,
					created_at: tw.created_at,
					url: "https://x.com/" + handle + "/status/" + tw.id,
					is_reply: tw.is_reply,
					is_retweet: tw.is_retweet,
					is_quote: tw.is_quote,
					quoted_author: tw.quoted_author,
					quoted_text: null,
					quoted_url: tw.quoted_url,
					media_urls: tw.media_urls
				});
			}
		}
		return {
			items: items,
			days: Object.keys(days).sort(),
			missingHandles: missingHandles,
			unregistered: Object.keys(unregistered)
		};
	}
	function updatePreview(autoFillRange) {
		var allDays = [];
		var rows = rowsEl.querySelectorAll(".tw-imp-row");
		for (var i = 0; i < rows.length; i++) {
			var p = parsedByRow.get(rows[i]) || [];
			for (var j = 0; j < p.length; j++) allDays.push(p[j].day);
		}
		if (autoFillRange && allDays.length > 0) {
			allDays.sort();
			if (!startEl.value) startEl.value = allDays[0];
			if (!endEl.value) endEl.value = allDays[allDays.length - 1];
		}
		var col = collectSelected();
		if (allDays.length === 0) {
			previewEl.hidden = true;
			return;
		}
		var msg = "抽出プレビュー: 対象 " + col.items.length + " 件（" + col.days.length + " 日分";
		if (col.days.length > 0) msg += ": " + col.days[0] + " 〜 " + col.days[col.days.length - 1];
		msg += "）";
		var warn = false;
		if (col.missingHandles.length > 0) {
			msg += " / ⚠ ハンドル未入力の行: " + col.missingHandles.join(", ");
			warn = true;
		}
		if (col.unregistered.length > 0) {
			msg += " / ⚠ 上の「対象ハンドル」に未登録（先に保存してください）: " + col.unregistered.join(", ");
			warn = true;
		}
		setNotice(previewEl, msg, warn);
	}
	function bindRow(row) {
		var fileInput = row.querySelector(".tw-imp-file");
		var handleInput = row.querySelector(".tw-imp-handle");
		var status = row.querySelector(".tw-imp-file-status");
		fileInput.addEventListener("change", function () {
			var file = fileInput.files && fileInput.files[0];
			if (!file) {
				parsedByRow.delete(row);
				status.textContent = "未選択";
				updatePreview(false);
				return;
			}
			status.textContent = "解析中...";
			file.text().then(function (raw) {
				var parsed = parseTweetsJs(raw);
				parsedByRow.set(row, parsed);
				status.textContent = "解析完了: " + parsed.length + " 件";
				updatePreview(true);
			}).catch(function (err) {
				parsedByRow.delete(row);
				status.textContent = "解析失敗: " + err.message;
				updatePreview(false);
			});
		});
		handleInput.addEventListener("input", function () { updatePreview(false); });
	}
	var initialRows = rowsEl.querySelectorAll(".tw-imp-row");
	for (var r = 0; r < initialRows.length; r++) bindRow(initialRows[r]);
	startEl.addEventListener("change", function () { updatePreview(false); });
	endEl.addEventListener("change", function () { updatePreview(false); });

	addRowBtn.addEventListener("click", function () {
		var p = document.createElement("p");
		p.className = "tw-imp-row";
		p.innerHTML = 'ハンドル: <input type="text" class="tw-imp-handle" size="18" placeholder="例: account_c"> <code>tweets.js</code>: <input type="file" class="tw-imp-file" accept=".js,.json"> <small class="tw-imp-file-status">未選択</small>';
		rowsEl.appendChild(p);
		bindRow(p);
	});

	function setButtonsDisabled(disabled) {
		runBtn.disabled = disabled;
		genOnlyBtn.disabled = disabled;
		window.__iswtImporting = disabled;
	}
	async function postJson(url, data) {
		var res = await fetch(url, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify(data)
		});
		var json = await res.json().catch(function () { return {}; });
		if (!res.ok) throw new Error(json.error || ("HTTP " + res.status));
		return json;
	}
	async function triggerGenerateBatch(daysList) {
		if (!hasOpenKodo) throw new Error("OPENKODO_API_KEY が未設定です。");
		var res = await postJson("/_admin/twitter/generate-batch", {
			csrf_token: csrf,
			days: daysList || [],
			start_day: startEl.value.trim() || null,
			end_day: endEl.value.trim() || null,
			skip_up_to_date: skipDoneEl.checked
		});
		return res;
	}

	runBtn.addEventListener("click", async function () {
		var col = collectSelected();
		if (col.missingHandles.length > 0) {
			setNotice(statusEl, "ハンドル名が未入力のファイル行があります（行: " + col.missingHandles.join(", ") + "）。", true);
			return;
		}
		if (col.unregistered.length > 0) {
			setNotice(statusEl, "上の「対象ハンドル」に未登録です。先に登録して保存してください: " + col.unregistered.join(", "), true);
			return;
		}
		if (col.items.length === 0) {
			setNotice(statusEl, "送信対象のツイートが 0 件です（ファイル選択と期間を確認してください）。", true);
			return;
		}
		setButtonsDisabled(true);
		try {
			var chunkSize = 150;
			var totalChunks = Math.ceil(col.items.length / chunkSize);
			var totalAcc = 0, totalDup = 0, totalRej = 0;
			var affected = Object.create(null);
			for (var c = 0; c < totalChunks; c++) {
				setNotice(statusEl, "取り込み中... (" + (c + 1) + "/" + totalChunks + " バッチ)", false);
				var chunk = col.items.slice(c * chunkSize, (c + 1) * chunkSize);
				var out = await postJson("/_admin/twitter/import-chunk", {
					csrf_token: csrf,
					source_label: "archive",
					tweets: chunk
				});
				totalAcc += out.accepted || 0;
				totalDup += out.duplicates || 0;
				totalRej += out.rejected || 0;
				var ad = out.affected_days || [];
				for (var d = 0; d < ad.length; d++) affected[ad[d]] = true;
			}
			var msg = "取り込み完了: 新規 " + totalAcc + " 件 / 重複 " + totalDup + " 件 / 除外 " + totalRej + " 件";
			if (enqueueEl.checked) {
				var affectedDays = Object.keys(affected).sort();
				if (affectedDays.length > 0) {
					var gen = await triggerGenerateBatch(affectedDays);
					msg += " → 生成キュー投入 " + gen.queued + " 日分（実行中スキップ " + gen.skipped_already_running + " / 生成済みスキップ " + gen.skipped_up_to_date + " / 最大 " + gen.max_concurrency + " 並列）";
				}
			}
			setNotice(statusEl, msg + "（2 秒後に画面を更新します）", false);
			setTimeout(function () { window.location.replace("/_admin/twitter"); }, 2000);
		} catch (err) {
			setNotice(statusEl, "エラー: " + err.message, true);
			setButtonsDisabled(false);
		}
	});

	genOnlyBtn.addEventListener("click", async function () {
		setButtonsDisabled(true);
		try {
			var gen = await triggerGenerateBatch([]);
			setNotice(
				statusEl,
				"期間生成キュー投入: " + gen.queued + " 日分（実行中スキップ " + gen.skipped_already_running + " / 生成済みスキップ " + gen.skipped_up_to_date + " / 空スキップ " + gen.skipped_empty + " / 最大 " + gen.max_concurrency + " 並列）。2 秒後に更新します…",
				false
			);
			setTimeout(function () { window.location.replace("/_admin/twitter"); }, 2000);
		} catch (err) {
			setNotice(statusEl, "エラー: " + err.message, true);
			setButtonsDisabled(false);
		}
	});
})();
</script>
"#,
    );

    body.push_str("<h3>日別まとめステータス・手動生成</h3>\n");
    if !active_jobs.is_empty() {
        body.push_str(&format!(
            "<div class=\"notice\">バックグラウンド生成を実行中です（処理中／順番待ち: <strong>{}</strong> 件・最大 {} 並列）。5 秒後に自動で画面を更新します… \
             <form class=\"inline-form\" method=\"post\" action=\"/_admin/twitter/cancel-all\">\n\
               <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
               <button type=\"submit\">キュー全停止</button>\n\
             </form></div>\n\
             <script>setTimeout(function(){{ if (!window.__iswtImporting) window.location.replace(\"/_admin/twitter\"); }}, 5000);</script>\n",
            active_jobs.len(),
            state.twitter_jobs.max_concurrency(),
            escape_html(&session.csrf_token),
        ));
    }
    if grouped.is_empty() {
        body.push_str("<p>まだ受信済みのツイートはありません。Edge / Firefox 拡張機能から X を閲覧するとここへ集まります。</p>\n");
    } else {
        body.push_str(
            "<table>\n\
             <thead><tr><th>日付</th><th>集計期間</th><th>件数</th><th>状態</th><th>操作</th></tr></thead>\n\
             <tbody>\n",
        );
        for (day_str, items) in grouped.iter().rev() {
            let Ok(day) = NaiveDate::parse_from_str(day_str, "%Y-%m-%d") else {
                continue;
            };
            let window = day_window_label(day, cfg.cutoff_hour);
            let job_state = active_jobs.get(day_str).copied();
            let status_html = if let Some(js) = job_state {
                let label = match js {
                    TwitterJobState::Queued => "順番待ち...",
                    TwitterJobState::Running => "生成中...",
                };
                if let Some(info) = inbox.summarized_days.get(day_str) {
                    format!(
                        "<strong>{label}</strong> <small>(<a href=\"/{}.html\">前回の記事</a>)</small>",
                        escape_html(&info.slug),
                    )
                } else {
                    format!("<strong>{label}</strong>")
                }
            } else if let Some(info) = inbox.summarized_days.get(day_str) {
                let outdated = if info.tweet_count != items.len() {
                    format!("（取得数更新: {}→{}）", info.tweet_count, items.len())
                } else {
                    String::new()
                };
                format!(
                    "<a href=\"/{}.html\">公開済み</a>{} <small>({})</small>",
                    escape_html(&info.slug),
                    escape_html(&outdated),
                    escape_html(&info.model),
                )
            } else if day >= active_day {
                "収集中（締切前）".to_string()
            } else if is_archive_only_day(items) {
                "未要約（アーカイブ・手動生成待ち）".to_string()
            } else {
                "未要約（自動実行待ち）".to_string()
            };

            let btn_html = if job_state.is_some() {
                "<button type=\"submit\" disabled>処理中</button>".to_string()
            } else {
                "<button type=\"submit\">今すぐ生成/再生成</button>".to_string()
            };

            body.push_str(&format!(
                "<tr>\n\
                 <td><code>{}</code></td>\n\
                 <td><small>{}</small></td>\n\
                 <td>{} 件</td>\n\
                 <td>{}</td>\n\
                 <td>\n\
                   <form class=\"inline-form\" method=\"post\" action=\"/_admin/twitter/generate\">\n\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n\
                     <input type=\"hidden\" name=\"day\" value=\"{}\">\n\
                     {btn_html}\n\
                   </form>\n\
                 </td>\n\
                 </tr>\n",
                escape_html(day_str),
                escape_html(&window),
                items.len(),
                status_html,
                escape_html(&session.csrf_token),
                escape_html(day_str),
            ));
        }
        body.push_str("</tbody>\n</table>\n");
    }

    if !inbox.tweets.is_empty() {
        body.push_str("<h3>最近取り込んだツイート（新しい順 15 件）</h3>\n<ul>\n");
        for item in inbox.tweets.iter().rev().take(15) {
            let preview: String = item.text.chars().take(80).collect();
            let browser = item.source_browser.as_deref().unwrap_or("-");
            let media_note = if item.media_urls.is_empty() {
                String::new()
            } else {
                format!(" [画像{}枚]", item.media_urls.len())
            };
            body.push_str(&format!(
                "  <li><code>{}</code> <strong>@{}</strong> [{}{}]: {} (<a href=\"{}\" target=\"_blank\" rel=\"noopener\">元</a>)</li>\n",
                escape_html(&item.created_at),
                escape_html(&item.handle),
                escape_html(browser),
                escape_html(&media_note),
                escape_html(&preview),
                escape_html(&item.url),
            ));
        }
        body.push_str("</ul>\n");
    }

    body.push_str("</div>\n");

    render_layout(
        state,
        LayoutPage {
            page_title: "Twitter 日記管理",
            content_html: &body,
            show_breadcrumbs: true,
            status: StatusCode::OK,
            session: Some(session),
            edit_slug: None,
        },
    )
}
