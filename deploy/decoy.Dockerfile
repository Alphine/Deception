FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p d2-decoy

FROM debian:stable-slim
COPY --from=build /src/target/release/d2-decoy /d2-decoy
ENTRYPOINT ["/d2-decoy"]
