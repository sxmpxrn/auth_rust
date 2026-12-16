# One image with all four binaries (sts, stsctl, auth-service, authctl);
# docker-compose.yml picks which one each container runs.
# Build from the repo root: auth-service depends on ../sts by path.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY sts/ sts/
COPY auth-service/ auth-service/
RUN cargo build --release --locked --manifest-path sts/Cargo.toml --bins \
 && cargo build --release --locked --manifest-path auth-service/Cargo.toml --bins

# Runs the SQL migrations + sets the auth_app password (one-shot, see docker-compose.yml)
FROM postgres:17-bookworm AS dbinit
COPY auth-service/migrations/ /migrations/
COPY deploy/db-init.sh /usr/local/bin/db-init.sh
RUN chmod 755 /usr/local/bin/db-init.sh
USER postgres
ENTRYPOINT ["/usr/local/bin/db-init.sh"]

# Generates certs, keys and configs into the stack's volumes on first start (one-shot)
FROM debian:bookworm-slim AS configinit
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/gen-config.sh deploy/config-init.sh /usr/local/bin/
RUN chmod 755 /usr/local/bin/gen-config.sh /usr/local/bin/config-init.sh
ENTRYPOINT ["/usr/local/bin/config-init.sh"]

FROM debian:bookworm-slim AS app
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin auth
COPY --from=build /src/sts/target/release/sts /src/sts/target/release/stsctl /usr/local/bin/
COPY --from=build /src/auth-service/target/release/auth-service /src/auth-service/target/release/authctl /usr/local/bin/
USER 10001
