.PHONY: help verify test clean

help:
	@echo "Targets:"
	@echo "  verify  run the full verification suite"
	@echo "  test    alias for verify"
	@echo "  clean   remove local caches"

test: verify

verify:
	node verify_all.mjs

clean:
	@rm -rf node_modules
