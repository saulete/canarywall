FROM rust:1-slim-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY decoys decoys
# Dependencies first, so they stay cached when only the code changes.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -r src
COPY src src
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
ARG CANARYWALL_TOML=examples/cloudflare.toml
WORKDIR /app
RUN chown nobody /app
COPY --from=build /build/target/release/canarywall /usr/local/bin/canarywall
COPY ${CANARYWALL_TOML} ${CANARYWALL_TOML}
# Keep its name: that way the panel tells you which repo file to change.
ENV CANARYWALL_CONFIG=${CANARYWALL_TOML}
USER nobody
# The panel listens on loopback, inside the container: no need to publish its port.
EXPOSE 8080
CMD ["canarywall"]
