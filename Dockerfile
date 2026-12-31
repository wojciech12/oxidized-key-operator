# The operator image: one static binary and nothing else. The build stages are Alpine, whose Rust
# targets musl and links statically.
FROM docker.io/library/rust:1.101-alpine AS chef
RUN cargo install cargo-chef --version 0.1.79 --locked
WORKDIR /src

FROM chef AS plan
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
# The dependencies alone first, so that a change to our code does not build them again.
COPY --from=plan /src/recipe.json .
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked --bin oxidized-key-operator

FROM scratch
COPY --from=build /src/target/release/oxidized-key-operator /oxidized-key-operator
USER 65532:65532
ENTRYPOINT ["/oxidized-key-operator"]
