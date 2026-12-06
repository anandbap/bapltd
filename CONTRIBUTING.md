# Contributing

Thanks for helping. Short version:

1. Open an issue before large changes.
2. Build and test the module you touched: `go build ./... && go test ./...` inside `bap-edge`, `bap-controlplane` or `bap-gateway`.
3. Run the identity harness, which must not regress: `python scripts/identity_demo.py --strict` (needs Python 3, `pip install cryptography`, and Go).
4. If you add or change a CLI command or flag, update `docs/CLI_REFERENCE.md` and run `python scripts/check_cli_reference.py`.
5. Never commit secrets, credential files or built binaries.

Security issues: see [SECURITY.md](SECURITY.md).
