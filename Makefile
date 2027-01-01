.PHONY: build test check audit lab artifacts container legacy-test qualify

build:
	cargo build --locked --release -p discovery-bridge

test:
	cargo test --locked --workspace

check:
	cargo fmt --all --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo xtask verify

audit:
	cargo audit --deny warnings

LAB_UNSHARE ?= unshare
lab:
	cargo build --locked -p discovery-bridge
	packaging/avahi/build.sh target/avahi.tar.gz lab
	$(LAB_UNSHARE) --map-root-user --net --mount --propagation private bash tests/rust/network.sh

artifacts: build
	packaging/avahi/build.sh
	cargo xtask package

container:
	mkdir -p dist
	docker buildx build --platform linux/amd64,linux/arm64 --output type=oci,dest=dist/discovery-bridge.oci.tar -f Containerfile .

legacy-test:
	$(MAKE) -f Makefile.legacy test

qualify:
	@blocked=0; for tier in standalone lanrith; do \
		cargo xtask qualify --tier $$tier || blocked=1; \
	done; exit $$blocked

.PHONY: resolver-lab
resolver-lab:
	RESOLVERS=1 $(MAKE) lab

.PHONY: fuzz split-lab baselines compiler-test
LANRITH ?= ../lanrith-rust
LANRITH_PYTHON ?= python3
fuzz:
	PROPTEST_CASES=2048 PROPTEST_RNG_SEED=42676 timeout 180 cargo test --locked --workspace --lib -- arbitrary_packet mutated_configuration registration_limits reordered_state_transitions

split-lab:
	SPLIT=1 $(MAKE) lab

baselines:
	$(LANRITH_PYTHON) tests/rust/baselines.py "$(LANRITH)"

compiler-test:
	cargo build --locked -p discovery-bridge
	$(LANRITH_PYTHON) tests/rust/compiler.py "$(LANRITH)"
