SHELL := /bin/bash
.PHONY: demo verify-ledger record-demo clean

# Auto-detect Docker Compose v2 plugin or standalone v1 binary
COMPOSE := $(shell if docker compose version >/dev/null 2>&1; then echo "docker compose"; else echo "docker-compose"; fi)

demo:
	@if [ -d audit.jsonl ]; then \
		echo "ERROR: audit.jsonl is a directory. Remove it and re-run 'make demo'."; \
		exit 1; \
	fi
	@touch audit.jsonl
	$(COMPOSE) build
	@set -o pipefail; \
		$(COMPOSE) up --abort-on-container-exit --exit-code-from ward-worker; \
		DEMO_EXIT=$$?; \
		$(COMPOSE) down --remove-orphans; \
		if [ $$DEMO_EXIT -ne 0 ]; then \
			echo "Demo exited with failure code $$DEMO_EXIT"; \
			exit $$DEMO_EXIT; \
		fi
	@$(MAKE) verify-ledger

verify-ledger:
	@if [ -x ./target/release/ward-proxy ]; then \
		./target/release/ward-proxy --verify-ledger ./audit.jsonl; \
	else \
		$(COMPOSE) run --rm --no-deps --entrypoint /usr/local/bin/ward-proxy ward-proxy --verify-ledger /app/audit.jsonl; \
	fi

record-demo:
	@echo "Pre-building Docker images so recording stays crisp and fast..."
	$(COMPOSE) build
	@if ! command -v vhs >/dev/null 2>&1; then \
		echo "ERROR: 'vhs' is not installed."; \
		echo ""; \
		echo "Install Charmbracelet VHS + dependencies (ffmpeg, ttyd):"; \
		echo "  macOS (Homebrew) : brew install vhs ffmpeg ttyd"; \
		echo "  Linux (Go)       : go install github.com/charmbracelet/vhs@latest"; \
		echo "  Debian/Ubuntu    : sudo apt-get install -y ffmpeg && # install vhs & ttyd releases"; \
		echo "  Docs             : https://github.com/charmbracelet/vhs#installation"; \
		exit 1; \
	fi
	vhs demo.tape

clean:
	$(COMPOSE) down --volumes --remove-orphans
	rm -f audit.jsonl audit.jsonl.bak
	touch audit.jsonl
