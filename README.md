# iswt-CMS

Kukiki-（Perl CGI）から移行するために作成中の、Rust 製軽量 CMS（ホームページ・Markdown 記事・将来的な掲示板 BBS 対応）。

## ディレクトリ構成

- `src/main.rs` — Axum Web サーバー本体
- `templates/layout.html` — 3ペイン HTML テンプレート（`minijinja`）
- `static/styles/homepage.css` — 2000年代 `binzume.net` 準拠のレトロ 3ペイン CSS
- `content/` — Markdown（`.md`）記事データ

## 起動方法（開発プレビュー）

```bash
cargo run
# http://127.0.0.1:3000/ で待ち受け（PORT=8080 cargo run でポート変更可）
```

## テスト

```bash
cargo test
```
