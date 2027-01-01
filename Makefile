PLUGINS := xgorm xkv xnats xoutbox xrealtime xhttp xtg xoss xmcp

.PHONY: all check test test-cgo0 test-race archguard tidy

all: check

check: test-cgo0 test-race archguard

test: test-cgo0

test-cgo0:
	@echo "==> Testing root module (CGO_ENABLED=0)"
	CGO_ENABLED=0 go test ./...
	@for p in $(PLUGINS); do \
		echo "==> Testing plugins/$$p (CGO_ENABLED=0)"; \
		(cd plugins/$$p && CGO_ENABLED=0 go test ./...) || exit 1; \
	done

test-race:
	@echo "==> Testing root module (-race)"
	go test -race ./...
	@for p in $(PLUGINS); do \
		echo "==> Testing plugins/$$p (-race)"; \
		(cd plugins/$$p && go test -race ./...) || exit 1; \
	done

archguard:
	@echo "==> Running archguard"
	go run ./cmd/archguard -root .

tidy:
	go mod tidy
	@for p in $(PLUGINS); do \
		(cd plugins/$$p && go mod tidy) || exit 1; \
	done
