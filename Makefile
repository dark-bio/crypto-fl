.PHONY: generate format version

# Formats our own Dart code and the Rust crate. This skips the vendored
# cargokit, whose build tool does not parse at the Dart version that
# pubspec.yaml sets.
format:
	fvm dart format lib test scripts example
	cargo fmt --all --manifest-path rust/Cargo.toml

generate:
	flutter_rust_bridge_codegen generate
	fvm dart run scripts/prefix_frb_symbols.dart
	$(MAKE) format

version:
ifndef VERSION
	$(error VERSION is not set. Usage: make version VERSION=x.y.z)
endif
	@echo "Setting version to $(VERSION)"
	sed -i '' 's/^version: .*/version: $(VERSION)/' pubspec.yaml
	sed -i '' "s/^version = .*/version = \"$(VERSION)\"/" rust/Cargo.toml
	sed -i '' "s/s\.version .*/s.version          = '$(VERSION)'/" ios/darkbio_crypto.podspec
	sed -i '' "s/s\.version .*/s.version          = '$(VERSION)'/" macos/darkbio_crypto.podspec
	$(MAKE) generate
