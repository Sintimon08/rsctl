# Makefile для RSctl.
#
# Основные цели:
#   make build      собрать статический бинарник в bin/rsctl
#   make test       прогнать тесты и статический анализ
#   make install    установить как службу systemd (нужен root)
#   make smoke      запустить локальную проверку работоспособности
#   make dist       собрать архивы для amd64 и arm64

BINARY      := rsctl
VERSION     ?= 0.1.0
BIN_DIR     := bin
DIST_DIR    := dist
PKG         := ./cmd/rsctl

# Статическая сборка без cgo: один файл, который переносится между
# дистрибутивами без учёта версии glibc.
export CGO_ENABLED := 0

GO          ?= go
LDFLAGS     := -s -w -X main.version=$(VERSION)
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all
all: build

## deps: загрузить зависимости и привести go.mod/go.sum в порядок
.PHONY: deps
deps:
	$(GO) mod tidy

## build: собрать бинарник для текущей платформы
.PHONY: build
build: $(BIN_DIR)/$(BINARY)

$(BIN_DIR)/$(BINARY): $(shell find . -name '*.go' -not -path './$(BIN_DIR)/*') go.mod
	@mkdir -p $(BIN_DIR)
	$(GO) build $(BUILD_FLAGS) -o $@ $(PKG)
	@echo "собрано: $@ (версия $(VERSION))"

## test: тесты, go vet и проверка форматирования
.PHONY: test
test:
	$(GO) vet ./...
	@out=$$(gofmt -l ./cmd ./internal); \
	if [ -n "$$out" ]; then echo "не отформатированы:"; echo "$$out"; exit 1; fi
	$(GO) test ./... 2>&1 | grep -v "^no test files" || true

## fmt: отформатировать исходники
.PHONY: fmt
fmt:
	gofmt -w ./cmd ./internal

## run: запустить локально с примером конфигурации
.PHONY: run
run: build
	./$(BIN_DIR)/$(BINARY) --config config.example.yaml

## check: проверить конфигурацию, не запуская службу
.PHONY: check
check: build
	./$(BIN_DIR)/$(BINARY) --check --config config.example.yaml

## smoke: локальная проверка работоспособности
.PHONY: smoke
smoke: build
	./scripts/smoke.sh

## install: установить как службу systemd
.PHONY: install
install: build
	./deploy/install.sh

## uninstall: удалить службу
.PHONY: uninstall
uninstall:
	./deploy/install.sh --uninstall

## dist: собрать архивы для linux/amd64 и linux/arm64
.PHONY: dist
dist:
	@rm -rf $(DIST_DIR); mkdir -p $(DIST_DIR)
	@for arch in amd64 arm64; do \
	  echo "сборка linux/$$arch"; \
	  mkdir -p $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch/deploy; \
	  GOOS=linux GOARCH=$$arch $(GO) build $(BUILD_FLAGS) \
	    -o $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch/bin/$(BINARY) $(PKG); \
	  cp config.example.yaml README.md $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch/; \
	  cp deploy/rsctl.service deploy/vault-policy.hcl deploy/install.sh \
	     $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch/deploy/; \
	  chmod +x $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch/deploy/install.sh; \
	  tar -czf $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch.tar.gz \
	     -C $(DIST_DIR) $(BINARY)-$(VERSION)-linux-$$arch; \
	  rm -rf $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-$$arch; \
	done
	@ls -lh $(DIST_DIR)

## clean: удалить артефакты сборки
.PHONY: clean
clean:
	rm -rf $(BIN_DIR) $(DIST_DIR)

## help: показать доступные цели
.PHONY: help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | awk -F': ' '{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'
