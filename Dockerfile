# Turnkey verification container for the full Mosoo workspace, Foundry EVM suite, and Python verifiers.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    FOUNDRY_DIR=/usr/local/foundry \
    PATH=/usr/local/cargo/bin:/usr/local/foundry/bin:${PATH}

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    build-essential \
    ca-certificates \
    clang \
    cmake \
    curl \
    git \
    libssl-dev \
    nodejs \
    pkg-config \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.94.0 \
    && rustup component add clippy rustfmt

RUN cargo install --locked cargo-audit

RUN curl -L https://foundry.paradigm.xyz | bash \
    && /usr/local/foundry/bin/foundryup

RUN python3 -m pip install --no-cache-dir --break-system-packages base58

WORKDIR /workspace
COPY . .

RUN chmod +x scripts/docker-verify.sh scripts/verify_all.sh scripts/build_guest.sh

CMD ["./scripts/docker-verify.sh"]
