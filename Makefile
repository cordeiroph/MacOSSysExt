# ─── per-developer config (gitignored) ────────────────────────────────────────
#
# Copy config.mk.example to config.mk and fill in your values before building.
# config.mk is gitignored and must never be committed.

-include config.mk

# ─── project layout ───────────────────────────────────────────────────────────

BIN_DIR      := build/bin
CERT_DIR     := build/certs
SERVER       := $(BIN_DIR)/file-monitor
CLIENT       := $(BIN_DIR)/file-monitor-client
ENTITLE      := entitlements.plist
PROFILES_DIR := $(HOME)/Library/MobileDevice/Provisioning\ Profiles
ZIP_NAME     := $(BIN_DIR)/file-monitor.zip

# ─── primary targets ──────────────────────────────────────────────────────────

.PHONY: all build sign dev dev-adhoc notarize run run-custom deps tidy clean certs show-entitlements install-profile

all: sign

deps:
	go mod download

tidy:
	go mod tidy

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

# Generate entitlements.plist from the template using TEAM_ID and BUNDLE_ID
# from config.mk. The file is regenerated whenever the template or config changes.
$(ENTITLE): entitlements.plist.tmpl config.mk
	@test -n "$(TEAM_ID)"   || { echo "error: TEAM_ID is not set in config.mk";   exit 1; }
	@test -n "$(BUNDLE_ID)" || { echo "error: BUNDLE_ID is not set in config.mk"; exit 1; }
	sed \
		-e 's/@@TEAM_ID@@/$(TEAM_ID)/g' \
		-e 's/@@BUNDLE_ID@@/$(BUNDLE_ID)/g' \
		entitlements.plist.tmpl > $@
	@echo "generated $@"

build: deps $(BIN_DIR) $(ENTITLE)
	CGO_ENABLED=1 go build -o $(SERVER) ./cmd/server
	go build -o $(CLIENT) ./cmd/client

install-profile:
	@test -n "$(PROVISION_PROFILE)" || \
		{ echo "error: PROVISION_PROFILE is not set in config.mk"; exit 1; }
	mkdir -p $(PROFILES_DIR)
	cp $(PROVISION_PROFILE) $(PROFILES_DIR)/

sign: build install-profile
	@test -n "$(SIGN_IDENTITY)" || \
		{ echo "error: SIGN_IDENTITY is not set in config.mk"; exit 1; }
	codesign \
		--force \
		--sign "$(SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID)" \
		--entitlements $(ENTITLE) \
		--options runtime \
		$(SERVER)
	@echo "signed $(SERVER)"
	codesign \
		--force \
		--sign "$(SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID).client" \
		--options runtime \
		$(CLIENT)
	@echo "signed $(CLIENT)"

# dev: signs with Apple Development identity + installs the dev provisioning
# profile. Requires a development profile that covers endpoint-security.client
# (needs prior Apple approval). See https://developer.apple.com/contact/request/system-extension
dev: build
	@test -n "$(DEV_SIGN_IDENTITY)"     || \
		{ echo "error: DEV_SIGN_IDENTITY is not set in config.mk";     exit 1; }
	@test -n "$(DEV_PROVISION_PROFILE)" || \
		{ echo "error: DEV_PROVISION_PROFILE is not set in config.mk"; exit 1; }
	mkdir -p $(PROFILES_DIR)
	cp $(DEV_PROVISION_PROFILE) $(PROFILES_DIR)/
	codesign \
		--force \
		--sign "$(DEV_SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID)" \
		--entitlements $(ENTITLE) \
		$(SERVER)
	@echo "dev-signed $(SERVER)"
	codesign \
		--force \
		--sign "$(DEV_SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID).client" \
		$(CLIENT)
	@echo "dev-signed $(CLIENT)"

# dev-adhoc: signs with the Apple Development certificate but without a
# provisioning profile. Two kernel enforcements must both be disabled:
#
#   amfi_get_out_of_my_way=0x1  — bypasses AMFI entitlement policy
#   cs_enforcement_disable=1    — bypasses code-signature page validation
#                                 (prevents LOAD_BADMACHO / error 2 at launch)
#
# taskgated also rejects ad-hoc signatures (--sign -) on binaries that claim
# restricted entitlements, so a real Apple Development certificate is used.
#
# Setup (one-time, no Recovery Mode needed):
#   1. Run: csrutil enable --without amfi   (from Recovery if not already done)
#   2. Run: sudo nvram boot-args="amfi_get_out_of_my_way=0x1 cs_enforcement_disable=1"
#   3. Reboot
dev-adhoc: build
	@test -n "$(DEV_SIGN_IDENTITY)" || \
		{ echo "error: DEV_SIGN_IDENTITY is not set in config.mk"; exit 1; }
	codesign \
		--force \
		--sign "$(DEV_SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID)" \
		--entitlements $(ENTITLE) \
		$(SERVER)
	@echo "dev-adhoc signed $(SERVER) (requires amfi_get_out_of_my_way=0x1 cs_enforcement_disable=1)"
	codesign \
		--force \
		--sign "$(DEV_SIGN_IDENTITY)" \
		--identifier "$(BUNDLE_ID).client" \
		$(CLIENT)
	@echo "dev-adhoc signed $(CLIENT)"

notarize: sign
	@test -n "$(NOTARY_PROFILE)" || \
		{ echo "error: NOTARY_PROFILE is not set in config.mk"; exit 1; }
	rm -f $(ZIP_NAME)
	zip $(ZIP_NAME) $(SERVER) $(CLIENT)
	xcrun notarytool submit $(ZIP_NAME) \
		--keychain-profile "$(NOTARY_PROFILE)" \
		--wait
	rm -f $(ZIP_NAME)
	@echo "notarized $(SERVER)"

run: sign
	sudo $(SERVER)

run-custom: sign
	sudo $(SERVER) -addr :50051

# ─── certificates ─────────────────────────────────────────────────────────────
#
# Generates a self-signed CA and individual server/client cert+key pairs inside
# $(CERT_DIR)/. Use with:
#
#   Server: sudo ./file-monitor -cert build/certs/server.crt -key build/certs/server.key \
#                               -client-cert build/certs/client.crt
#   Client: ./file-monitor-client -server-cert build/certs/server.crt \
#                                  -cert build/certs/client.crt -key build/certs/client.key
#
# Private keys are gitignored — never commit them.

certs:
	mkdir -p $(CERT_DIR)
	@echo "==> Generating CA key and self-signed certificate"
	openssl genrsa -out $(CERT_DIR)/ca.key 4096
	openssl req -new -x509 -days 3650 -key $(CERT_DIR)/ca.key \
	  -out $(CERT_DIR)/ca.crt \
	  -subj "/CN=ES Monitor CA"

	@echo "==> Generating server key and certificate (SAN: localhost / 127.0.0.1)"
	openssl genrsa -out $(CERT_DIR)/server.key 4096
	openssl req -new -key $(CERT_DIR)/server.key \
	  -out $(CERT_DIR)/server.csr \
	  -subj "/CN=localhost"
	printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > $(CERT_DIR)/server.ext
	openssl x509 -req -days 365 \
	  -in $(CERT_DIR)/server.csr \
	  -CA $(CERT_DIR)/ca.crt -CAkey $(CERT_DIR)/ca.key -CAcreateserial \
	  -out $(CERT_DIR)/server.crt \
	  -extfile $(CERT_DIR)/server.ext
	rm -f $(CERT_DIR)/server.csr $(CERT_DIR)/server.ext $(CERT_DIR)/ca.srl

	@echo "==> Generating client key and certificate"
	openssl genrsa -out $(CERT_DIR)/client.key 4096
	openssl req -new -key $(CERT_DIR)/client.key \
	  -out $(CERT_DIR)/client.csr \
	  -subj "/CN=ES Monitor Client"
	openssl x509 -req -days 365 \
	  -in $(CERT_DIR)/client.csr \
	  -CA $(CERT_DIR)/ca.crt -CAkey $(CERT_DIR)/ca.key -CAcreateserial \
	  -out $(CERT_DIR)/client.crt
	rm -f $(CERT_DIR)/client.csr $(CERT_DIR)/ca.srl

	@echo ""
	@echo "Certificates written to $(CERT_DIR)/"
	@echo "  $(CERT_DIR)/ca.crt          CA certificate"
	@echo "  $(CERT_DIR)/server.crt/key  Server TLS certificate and private key"
	@echo "  $(CERT_DIR)/client.crt/key  Client TLS certificate and private key"

# ─── helpers ──────────────────────────────────────────────────────────────────

show-entitlements: build
	codesign -d --entitlements - $(SERVER) 2>&1

clean:
	rm -rf $(BIN_DIR) $(ENTITLE)

# If config.mk is missing, print a helpful message and abort.
config.mk:
	$(error config.mk not found — copy config.mk.example to config.mk and fill in your values)

# ─── example client (grpcurl) ─────────────────────────────────────────────────
#
# Subscribe to NOTIFY_OPEN (event_type=1) for all processes except "loginwindow":
#
#   grpcurl -plaintext -d @ localhost:50051 monitor.ESMonitor/Subscribe <<'EOF'
#   {"subscribe":{"id":"my-client","event_types":[1],"ignored_process_paths":["loginwindow"]}}
#   EOF
#
# Respond to an AUTH event (event_id from the notification):
#   {"decision":{"event_id":"auth-0","allow":true}}
