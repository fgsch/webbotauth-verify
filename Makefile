.DEFAULT_GOAL := help

.PHONY: help check format format-check lint test bench bench-allocations msrv coverage coverage-html audit outdated clean

help: ## Show available targets
	@awk 'BEGIN { FS = ":.*## " } \
		/^[[:alnum:]_-]+:.*## / { printf "\033[36m%-30s\033[0m %s\n", $$1, $$2 }' \
		$(MAKEFILE_LIST)

check: format-check lint coverage ## Run formatting, lint, tests, and coverage
	cargo test --locked --doc
	cargo test --locked --features ml-dsa

format: ## Format code
	cargo fmt --all

format-check: ## Check code formatting
	cargo fmt -- --check

lint: ## Run clippy with warnings denied, with and without ml-dsa
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --all-targets --all-features -- -D warnings

test: ## Run tests with and without ml-dsa
	cargo test --locked
	cargo test --locked --features ml-dsa

bench: ## Run timing benchmarks, ML-DSA-44 included
	cargo bench --locked --bench verify --features ml-dsa

bench-allocations: ## Report allocation counts and peak live heap for benchmark requests
	cargo bench --locked --bench verify_allocations

# Keep the toolchain in sync with Cargo.toml's rust-version.
msrv: ## Check all targets on the minimum supported Rust version
	cargo +1.95.0 check --locked --all-targets
	cargo +1.95.0 check --locked --all-targets --features ml-dsa

coverage: ## Generate coverage summary (requires cargo-llvm-cov and llvm-tools-preview)
	cargo llvm-cov --locked

coverage-html: ## Generate HTML coverage report (requires cargo-llvm-cov and llvm-tools-preview)
	cargo llvm-cov --locked --html

audit: ## Audit dependencies for vulnerabilities (requires cargo-audit)
	cargo audit

outdated: ## Report outdated dependencies (requires cargo-outdated)
	cargo outdated

clean: ## Remove build artifacts
	cargo clean
