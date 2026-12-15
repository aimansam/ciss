.PHONY: build release install clean

build:
	cargo build

release:
	cargo build --release

install: release
	cp target/release/ciss /usr/local/bin/ciss
	@echo "ciss installed to /usr/local/bin/ciss"

clean:
	cargo clean
