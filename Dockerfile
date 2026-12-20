FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /build
COPY rust-toolchain.toml ./
RUN cargo install --locked --version 0.9.3 --features cli cargo-about

COPY Cargo.toml Cargo.lock LICENSE about.toml licenses.hbs ./
COPY .cargo/config.toml .cargo/
COPY src/ src/
ARG GIT_COMMIT
RUN cargo build --locked --release --bin domainor \
    && strip target/release/domainor \
    && cargo about generate --locked --fail \
        --target "$(rustc --print host-tuple)" licenses.hbs > /THIRD-PARTY-LICENSES \
    && cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" /RUST-LICENSES.html \
    && install -d -m 0750 /state

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
ARG GIT_COMMIT
LABEL org.opencontainers.image.source="https://github.com/0xmichalis/domainor" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.licenses="LicenseRef-MITNC-1.0"
COPY --from=build /build/target/release/domainor /usr/local/bin/domainor
COPY --from=build --chown=65532:65532 /state/ /var/lib/domainor/
COPY LICENSE /usr/share/doc/domainor/LICENSE
COPY --from=build /THIRD-PARTY-LICENSES /RUST-LICENSES.html /usr/share/doc/domainor/
USER 65532:65532
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/domainor"]
CMD ["serve", "/etc/domainor/config.toml"]
