FROM rust:1-bookworm AS builder

# native-tls (OpenSSL) のビルドに必要な開発ヘッダ・pkg-config を明示的に確保
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# 先に依存クレートだけビルドして Docker レイヤキャッシュを効かせる（コード変更時の再ビルド高速化）
COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/iswt-cms* target/release/deps/iswt_cms* target/release/.fingerprint/iswt-cms-*

# 実ソースをコピーして本番バイナリをビルド（build.rs に Git 短縮ハッシュを渡す）
ARG ISWT_GIT_HASH=
ENV ISWT_GIT_HASH=${ISWT_GIT_HASH}
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -s /bin/sh appuser

WORKDIR /app
COPY --from=builder /build/target/release/iswt-cms /app/iswt-cms
COPY templates /app/templates
COPY static/styles /app/static/styles
COPY content.example /app/content.example
COPY docker/entrypoint.sh /app/entrypoint.sh

# Windows 側の改行 (CRLF) 混入でも起動失敗しないよう \r を除去し、uid=1000 に揃える
RUN mkdir -p /app/content /app/data /app/static/data /app/static/counter \
    && sed -i 's/\r$//' /app/entrypoint.sh \
    && chmod +x /app/entrypoint.sh \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 3000

ENTRYPOINT ["/app/entrypoint.sh"]
