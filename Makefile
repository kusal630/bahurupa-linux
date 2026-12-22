#!/usr/bin/env make
# Convenience wrapper around the Rust workspace build, tests and packager.
.PHONY: build test smoke deb clean

build:
	cargo build --release -p rethinkd -p rethinkctl -p rethink-app

test:
	cargo test --workspace

smoke:
	./packaging/smoke.sh

deb:
	./packaging/build-deb.sh

clean:
	cargo clean
	rm -rf dist src/*/__pycache__ src/*/*/__pycache__ tests/__pycache__
