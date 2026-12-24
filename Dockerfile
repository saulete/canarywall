FROM rust:1-slim-bookworm AS obra
WORKDIR /obra
COPY Cargo.toml Cargo.lock ./
# Primero las dependencias, para que queden en caché si solo cambia el código.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -r src
COPY src src
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
ARG CANARYWALL_TOML=ejemplos/cloudflare.toml
WORKDIR /app
RUN chown nobody /app
COPY --from=obra /obra/target/release/canarywall /usr/local/bin/canarywall
COPY ${CANARYWALL_TOML} ${CANARYWALL_TOML}
# Con su nombre: así el panel dice qué fichero del repo hay que cambiar.
ENV CANARYWALL_CONFIG=${CANARYWALL_TOML}
USER nobody
# El panel escucha en loopback, dentro del contenedor: no hay que publicar su puerto.
EXPOSE 8080
CMD ["canarywall"]
