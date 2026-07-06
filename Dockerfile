# Build stage
FROM rust:1.85-slim-bookworm AS builder

WORKDIR /app

# Copy manifests
COPY Cargo.toml Cargo.lock ./

# Create dummy main.rs to build dependencies first (caching)
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN mkdir migrations && touch migrations/.gitkeep
RUN cargo build --release 2>/dev/null || true

# Copy actual source
COPY . .

# Build the application
RUN cargo build --release

# Runtime stage
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the binary and migrations
COPY --from=builder /app/target/release/LockGrid /app/LockGrid
COPY --from=builder /app/migrations /app/migrations

EXPOSE 8080

CMD ["/app/LockGrid"]
