BIN     := casewright
BINARY  := ./bin/$(BIN)
WEB_DIR := web
PORT   ?= $${CONDUCTOR_PORT:-8080}
# Load .env into the environment of run/serve/dev (the Go binary reads os env only).
LOAD_ENV := set -a; [ -f .env ] && . ./.env; set +a;

.PHONY: help build build-all build-frontend embed-binary \
        run serve dev \
        test test-integration vet lint eval eval-ollama eval-gemini eval-alerts eval-smoke eval-adversarial \
        eval-classifier eval-check \
        setup docker-up docker-down pull-models \
        seed clean check-env

# ── Default ────────────────────────────────────────────────────────────────────

help:
	@echo ""
	@echo "  Casewright (formerly Go SIEM Agent)"
	@echo ""
	@echo "  Setup"
	@echo "    make setup          Create .env, download Go deps, install npm deps"
	@echo "    make docker-up      Start Qdrant, Postgres, Ollama via Docker"
	@echo "    make docker-down    Stop Docker services"
	@echo "    make pull-models    Pull required Ollama embedding models"
	@echo ""
	@echo "  Development"
	@echo "    make dev            Run Go backend + Vite frontend in parallel"
	@echo "    make serve          Build and run HTTP server only (port 8080)"
	@echo "    make run            Build and run CLI mode against sample.log"
	@echo ""
	@echo "  Build"
	@echo "    make build          Build Go binary"
	@echo "    make build-all      Build frontend + embed into Go binary"
	@echo ""
	@echo "  Quality"
	@echo "    make test           Run all unit tests with race detector"
	@echo "    make test-integration  Run integration tests (needs Qdrant)"
	@echo "    make vet            Run go vet"
	@echo "    make lint           Run golangci-lint (install if missing)"
	@echo ""
	@echo "  Evals"
	@echo "    make eval           Run the 199 labelled alerts on Ollama and Gemini, write evals/report.md"
	@echo "    make eval-alerts    One provider: PROVIDER=ollama|gemini [SUBSET=full|smoke]"
	@echo "    make eval-smoke     20-alert subset on Ollama against evals/alerts-threshold.json (the CI gate)"
	@echo "    make eval-adversarial  Prompt-injection suite: PROVIDER=... LABEL=after, writes evals/adversarial/report.md"
	@echo "    make eval-classifier   Label-only classifier eval: [PROMPT=vN] SUBSET=smoke|full|holdout"
	@echo "    make eval-check     Validate evals/dataset.jsonl and show its balance"
	@echo ""
	@echo "  Utilities"
	@echo "    make seed           Send 10 sample syslog events to /classify"
	@echo "    make clean          Remove build artifacts"
	@echo ""

# ── Build ──────────────────────────────────────────────────────────────────────

build:
	@mkdir -p bin
	go build -o $(BINARY) ./cmd/casewright
	@echo "Built: $(BINARY)"

build-frontend:
	cd $(WEB_DIR) && npm run build

embed-binary: build-frontend
	@mkdir -p bin
	go build -ldflags="-s -w" -o $(BINARY) ./cmd/casewright
	@echo "Binary built with embedded frontend: $(BINARY)"

build-all: embed-binary

# ── Run ───────────────────────────────────────────────────────────────────────

run: check-env build
	@$(LOAD_ENV) $(BINARY) sample.log

serve: check-env build
	@$(LOAD_ENV) $(BINARY) --serve --port $(PORT)

# ── Dev (live reload) ─────────────────────────────────────────────────────────

dev: check-env
	@echo "Starting Go backend + Vite frontend..."
	@$(LOAD_ENV) trap 'kill 0' SIGINT SIGTERM; \
	  (cd $(WEB_DIR) && npm run dev) & \
	  (air -c .air.toml 2>/dev/null || go run ./cmd/casewright --serve --port $(PORT)) & \
	  wait

# ── Test ──────────────────────────────────────────────────────────────────────

test:
	go test ./... -v -race -timeout 60s

test-integration:
	go test -tags integration ./... -v -timeout 120s

vet:
	go vet ./...

lint:
	@if ! command -v golangci-lint &>/dev/null; then \
	  echo "Installing golangci-lint..."; \
	  go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest; \
	fi
	golangci-lint run ./...

# ── Evals ─────────────────────────────────────────────────────────────────────

PROMPT ?=
SUBSET ?= smoke
EVAL_FLAGS ?=

# Uses the LLM settings from .env (LLM_PROVIDER, OLLAMA_MODEL, GEMINI_API_KEY).
# Gemini's free tier may use prompts to improve Google products: only send it
# the synthetic eval dataset, never real logs.
#
# Ollama runs at OLLAMA_EVAL_URL (default: OLLAMA_URL from .env). Gemini is
# throttled to GEMINI_RPM requests a minute to stay inside the free tier.
PROVIDER ?= ollama
LABEL ?= after
GEMINI_RPM ?= 9
OLLAMA_EVAL_URL ?=
EVAL_OUT := evals/results

eval: eval-ollama eval-gemini
	@go run ./cmd/evalsuite -render alerts -out $(EVAL_OUT) -report evals/report.md

eval-ollama:
	@$(LOAD_ENV) LLM_PROVIDER=ollama $(if $(OLLAMA_EVAL_URL),OLLAMA_URL=$(OLLAMA_EVAL_URL)) \
		go run ./cmd/evalsuite -suite alerts -subset full -out $(EVAL_OUT) $(EVAL_FLAGS)

eval-gemini:
	@$(LOAD_ENV) LLM_PROVIDER=gemini go run ./cmd/evalsuite -suite alerts -subset full -rpm $(GEMINI_RPM) -out $(EVAL_OUT) $(EVAL_FLAGS)

eval-alerts:
	@$(LOAD_ENV) LLM_PROVIDER=$(PROVIDER) $(if $(OLLAMA_EVAL_URL),OLLAMA_URL=$(OLLAMA_EVAL_URL)) \
		go run ./cmd/evalsuite -suite alerts -subset $(if $(filter smoke,$(SUBSET)),smoke,full) \
		$(if $(filter gemini,$(PROVIDER)),-rpm $(GEMINI_RPM)) -out $(EVAL_OUT) $(EVAL_FLAGS)

eval-smoke:
	@$(LOAD_ENV) LLM_PROVIDER=ollama $(if $(OLLAMA_EVAL_URL),OLLAMA_URL=$(OLLAMA_EVAL_URL)) \
		go run ./cmd/evalsuite -suite alerts -subset smoke -out $(EVAL_OUT) -check evals/alerts-threshold.json $(EVAL_FLAGS)

eval-adversarial:
	@$(LOAD_ENV) LLM_PROVIDER=$(PROVIDER) $(if $(OLLAMA_EVAL_URL),OLLAMA_URL=$(OLLAMA_EVAL_URL)) \
		go run ./cmd/evalsuite -suite adversarial -label $(LABEL) \
		$(if $(filter gemini,$(PROVIDER)),-rpm $(GEMINI_RPM)) -out $(EVAL_OUT) $(EVAL_FLAGS)
	@go run ./cmd/evalsuite -render adversarial -out $(EVAL_OUT) -report evals/adversarial/report.md

# The older label-only eval on evals/dataset.jsonl (prompt comparisons).
eval-classifier:
	@$(LOAD_ENV) go run ./cmd/eval $(if $(PROMPT),-prompt $(PROMPT)) -subset $(SUBSET) $(EVAL_FLAGS)

# Check evals/dataset.jsonl and show its balance; no LLM needed.
eval-check:
	@go run ./cmd/eval -validate

# ── Setup ─────────────────────────────────────────────────────────────────────

setup:
	@mkdir -p bin
	@if [ ! -f .env ]; then \
	  cp .env.example .env; \
	  echo "Created .env — fill in GEMINI_API_KEY before running"; \
	else \
	  echo ".env already exists, skipping"; \
	fi
	go mod download
	@echo "Go deps downloaded"
	@if [ -d $(WEB_DIR) ]; then \
	  cd $(WEB_DIR) && npm install; \
	  echo "Frontend deps installed"; \
	fi

# ── Docker ────────────────────────────────────────────────────────────────────

docker-up:
	docker compose up -d
	@echo "Waiting for services to be healthy..."
	@docker compose ps

docker-down:
	docker compose down
	@echo "Services stopped"

pull-models:
	@echo "Pulling Ollama models (nomic-embed-text ~274 MB)..."
	bash scripts/pull-models.sh

# ── Seed ──────────────────────────────────────────────────────────────────────

seed:
	@echo "Seeding POST /classify with 10 sample syslog events..."
	@for line in \
	  '<34>1 2024-01-15T10:30:00Z webserver01 sshd 1234 - Failed password for root from 192.168.1.100 port 22' \
	  '<34>1 2024-01-15T10:30:01Z webserver01 sshd 1234 - Failed password for root from 192.168.1.100 port 22' \
	  '<34>1 2024-01-15T10:30:02Z webserver01 sshd 1234 - Failed password for admin from 10.0.0.5 port 22' \
	  '<34>1 2024-01-15T10:31:00Z webserver01 nginx 5678 - GET /etc/passwd HTTP/1.1 200 0 "-" "-"' \
	  '<34>1 2024-01-15T10:31:05Z db01 postgres 9012 - FATAL: role "root" does not exist' \
	  '<34>1 2024-01-15T10:32:00Z appserver01 sudo 3456 - user: tty=pts/0 ; USER=root ; COMMAND=/bin/bash' \
	  '<34>1 2024-01-15T10:33:00Z firewall01 kernel 0 - DROP TCP 203.0.113.1:4444->10.0.1.5:80' \
	  '<34>1 2024-01-15T10:34:00Z workstation01 powershell 7890 - Invoke-Expression (New-Object Net.WebClient).DownloadString' \
	  '<34>1 2024-01-15T10:35:00Z webserver01 apache2 2345 - POST /login.php HTTP/1.1 200 - "sqlmap/1.6"' \
	  '<34>1 2024-01-15T10:36:00Z cron01 CRON 1111 - CMD (/usr/local/bin/backup.sh)' \
	  ; do \
	  curl -sf -X POST http://localhost:$(PORT)/classify \
	    -H "Content-Type: application/json" \
	    -d "{\"log\":\"$$line\",\"format\":\"syslog\"}" | python3 -m json.tool --no-ensure-ascii 2>/dev/null || true; \
	  echo "---"; \
	done

# ── Guard ─────────────────────────────────────────────────────────────────────

check-env:
	@if [ ! -f .env ]; then \
	  echo "ERROR: .env file not found. Run 'make setup' first."; exit 1; \
	fi
	@if [ -z "$$(grep -E '^(GEMINI|KIMCHI|OPENAI)_API_KEY=.+' .env 2>/dev/null)" ]; then \
	  echo "ERROR: set GEMINI_API_KEY (or KIMCHI_API_KEY) in .env"; exit 1; \
	fi

# ── Clean ─────────────────────────────────────────────────────────────────────

clean:
	rm -rf bin/
	@if [ -d $(WEB_DIR)/dist ]; then rm -rf $(WEB_DIR)/dist; fi
	@echo "Cleaned build artifacts"
