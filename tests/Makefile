CC ?= gcc
GO ?= $(or $(shell command -v go 2>/dev/null),/usr/local/go/bin/go)
CFLAGS ?= -std=c11 -Wall -Wextra -Werror
BUILD_DIR ?= /var/lib/oncache/build/FNCache/tests
TARGET := $(BUILD_DIR)/abi-layout
BEHAVIOR_TARGET := $(BUILD_DIR)/bpf-behavior
RUN ?= sudo -n
INCLUDES := -I../bpf/include
BPF_DIR := ../bpf
NORMAL_OBJ := $(BUILD_DIR)/bpf-normal/tc_prog_kern.o
ADJUST_OBJ := $(BUILD_DIR)/bpf-fail-adjust/tc_prog_kern.o
STORE_OBJ := $(BUILD_DIR)/bpf-fail-store/tc_prog_kern.o
REDIRECT_OBJ := $(BUILD_DIR)/bpf-fail-redirect/tc_prog_kern.o
INTEGRATION_BUILD_DIR ?= $(BUILD_DIR)/m2-integration
INTEGRATION_BPF_OBJ := $(INTEGRATION_BUILD_DIR)/bpf/tc_prog_kern.o

.PHONY: all test test-bpf test-m2-integration test-m2-local-runtime helm-lint helm-template helm-test observability-test clean

all: $(TARGET)

$(TARGET): abi_layout.c ../bpf/include/oncache_abi.h
	@mkdir -p "$(BUILD_DIR)"
	$(CC) $(CFLAGS) $(INCLUDES) -o "$@" "$<"

test: $(TARGET)
	"$(TARGET)"

$(NORMAL_OBJ):
	$(MAKE) -C "$(BPF_DIR)" BUILD_DIR="$(BUILD_DIR)/bpf-normal"

$(ADJUST_OBJ):
	$(MAKE) -C "$(BPF_DIR)" BUILD_DIR="$(BUILD_DIR)/bpf-fail-adjust" CFLAGS="-DONCACHE_TEST_FAIL_ADJUST_ROOM"

$(STORE_OBJ):
	$(MAKE) -C "$(BPF_DIR)" BUILD_DIR="$(BUILD_DIR)/bpf-fail-store" CFLAGS="-DONCACHE_TEST_FAIL_STORE_BYTES"

$(REDIRECT_OBJ):
	$(MAKE) -C "$(BPF_DIR)" BUILD_DIR="$(BUILD_DIR)/bpf-fail-redirect" CFLAGS="-DONCACHE_TEST_FAIL_REDIRECT"

$(BEHAVIOR_TARGET): bpf_behavior_test.c ../bpf/include/oncache_abi.h
	@mkdir -p "$(BUILD_DIR)"
	$(CC) $(CFLAGS) $(INCLUDES) -o "$@" "$<" $$(pkg-config --libs libbpf) -lpthread

test-bpf: $(BEHAVIOR_TARGET) $(NORMAL_OBJ) $(ADJUST_OBJ) $(STORE_OBJ) $(REDIRECT_OBJ)
	$(RUN) "$(BEHAVIOR_TARGET)" "$(NORMAL_OBJ)" "$(ADJUST_OBJ)" "$(STORE_OBJ)" "$(REDIRECT_OBJ)"

$(INTEGRATION_BPF_OBJ):
	$(MAKE) -C "$(BPF_DIR)" BUILD_DIR="$(INTEGRATION_BUILD_DIR)/bpf"

test-m2-integration: $(INTEGRATION_BPF_OBJ)
	$(RUN) env ONCACHE_M2_INTEGRATION=1 ONCACHE_BPF_ELF="$(abspath $(INTEGRATION_BPF_OBJ))" "$(GO)" test -tags=integration -count=1 ../tests/integration

M2_LOCAL_BUILD_DIR ?= $(BUILD_DIR)/m2-local-runtime
M2_LOCAL_BIN := $(M2_LOCAL_BUILD_DIR)/oncache-agent
M2_RUNTIME_MANIFEST ?=
M2_RUNTIME_PIN_ROOT ?=
M2_RUNTIME_STATE_PATH ?=
M2_RUNTIME_MARKER_COMMENT ?=
M2_RUNTIME_UNDERLAY_IFNAME ?=
M2_RUNTIME_CLEANUP ?= 0

$(M2_LOCAL_BIN):
	@mkdir -p "$(M2_LOCAL_BUILD_DIR)"
	$(GO) build -o "$@" ../cmd/oncache-agent

test-m2-local-runtime: $(M2_LOCAL_BIN)
	test -n "$(M2_RUNTIME_MANIFEST)"
	test -n "$(M2_RUNTIME_PIN_ROOT)"
	test -n "$(M2_RUNTIME_STATE_PATH)"
	test -n "$(M2_RUNTIME_MARKER_COMMENT)"
	test -n "$(M2_RUNTIME_UNDERLAY_IFNAME)"
	$(RUN) env PATH="/opt/oncache/bin:/opt/oncache/sbin:/usr/local/go/bin:/usr/lib/llvm-18/bin:/usr/local/sbin:/usr/sbin:/sbin:$$PATH" ONCACHE_M2_LOCAL=1 ONCACHE_AGENT_BIN="$(abspath $(M2_LOCAL_BIN))" ONCACHE_STATIC_MANIFEST="$(abspath $(M2_RUNTIME_MANIFEST))" ONCACHE_M2_PIN_ROOT="$(M2_RUNTIME_PIN_ROOT)" ONCACHE_M2_STATE_PATH="$(M2_RUNTIME_STATE_PATH)" ONCACHE_M2_MARKER_COMMENT="$(M2_RUNTIME_MARKER_COMMENT)" ONCACHE_M2_UNDERLAY_IFNAME="$(M2_RUNTIME_UNDERLAY_IFNAME)" ONCACHE_M2_CLEANUP="$(M2_RUNTIME_CLEANUP)" "$(GO)" test -tags=integration -count=1 -run '^TestM2LocalStaticRuntime$$' ../tests/integration

HELM ?= helm
CHART_DIR ?= ../charts/oncache

helm-lint:
	command -v "$(HELM)" >/dev/null
	"$(HELM)" lint "$(CHART_DIR)"

helm-template:
	command -v "$(HELM)" >/dev/null
	"$(HELM)" template oncache "$(CHART_DIR)"

OBSERVABILITY_DIR := $(CHART_DIR)/files/observability
RUNBOOK_DIR ?= ../docs/runbooks

observability-test:
	command -v jq >/dev/null
	command -v promtool >/dev/null
	jq -e . "$(OBSERVABILITY_DIR)/dashboards/overview.json" >/dev/null
	jq -e . "$(OBSERVABILITY_DIR)/dashboards/datapath.json" >/dev/null
	promtool check rules "$(OBSERVABILITY_DIR)/prometheus-rules.yaml"
	@set -eu; \
		dashboard_rules="$$(mktemp)"; \
		trap 'rm -f "$$dashboard_rules"' EXIT; \
		for dashboard in "$(OBSERVABILITY_DIR)/dashboards/overview.json" "$(OBSERVABILITY_DIR)/dashboards/datapath.json"; do \
			jq -c '[.panels[].targets[].expr] | to_entries | {groups: [{name: "fncache-dashboard-queries", rules: map({alert: ("DashboardQuery" + (.key | tostring)), expr: .value})}]}' "$$dashboard" >"$$dashboard_rules"; \
			promtool check rules "$$dashboard_rules"; \
		done; \
		rules="$(OBSERVABILITY_DIR)/prometheus-rules.yaml"; \
		files="$$(sed -n 's#.*docs/runbooks/##p' "$$rules" | sort -u)"; \
		test -n "$$files"; \
		for file in $$files; do \
			path="$(RUNBOOK_DIR)/$$file"; \
			test -f "$$path" || { echo "missing runbook: $$path"; exit 1; }; \
			for heading in '## PromQL' '## Relevant logs' '## Diagnosis' '## Recovery'; do \
				grep -Fq "$$heading" "$$path" || { echo "missing $$heading in $$path"; exit 1; }; \
			done; \
		done; \
		test "$$(printf '%s\n' "$$files" | wc -l)" -eq 8

helm-test:
	command -v "$(HELM)" >/dev/null
	@set -eu; \
		rendered="$$(mktemp)"; \
		rbac_error="$$(mktemp)"; \
		observability_error="$$(mktemp)"; \
		trap 'rm -f "$$rendered" "$$rbac_error" "$$observability_error"' EXIT; \
		"$(HELM)" template oncache "$(CHART_DIR)" >"$$rendered"; \
		if grep -Fxq 'kind: Service' "$$rendered"; then \
			echo "expected metrics Service to be disabled by default"; \
			exit 1; \
		fi; \
		if grep -Fxq 'kind: ServiceMonitor' "$$rendered"; then \
			echo "expected ServiceMonitor to be disabled by default"; \
			exit 1; \
		fi; \
		if grep -Fxq 'kind: NetworkPolicy' "$$rendered"; then \
			echo "expected NetworkPolicy to be disabled by default"; \
			exit 1; \
		fi; \
		if grep -Fxq 'kind: PrometheusRule' "$$rendered"; then \
			echo "expected PrometheusRule to be disabled by default"; \
			exit 1; \
		fi; \
		if grep -Fq 'oncache-oncache-dashboards' "$$rendered"; then \
			echo "expected Grafana dashboard ConfigMap to be disabled by default"; \
			exit 1; \
		fi; \
		grep -Fq 'debugState: false' "$$rendered"; \
		"$(HELM)" template oncache "$(CHART_DIR)" \
			--set config.server.listenAddress=:9191 \
			--set metrics.port=9191 \
			--set metrics.enabled=true \
			--set metrics.serviceMonitor.port=1-metrics \
			--set metrics.serviceMonitor.enabled=true \
			--set metrics.serviceMonitor.scrapeTimeout=10s \
			--set metrics.networkPolicy.enabled=true \
			--set monitoring.dashboards.enabled=true \
			--set monitoring.prometheusRule.enabled=true \
			--set monitoring.prometheusRule.labels.release=prometheus >"$$rendered"; \
		grep -Fq 'listenAddress: ":9191"' "$$rendered"; \
		grep -Fq 'name: "1-metrics"' "$$rendered"; \
		grep -Fq 'containerPort: 9191' "$$rendered"; \
		grep -Fq '      port: 9191' "$$rendered"; \
		grep -Fq 'targetPort: "1-metrics"' "$$rendered"; \
		grep -Fq 'path: "/livez"' "$$rendered"; \
		grep -Fq 'path: "/readyz"' "$$rendered"; \
		grep -Fq 'initialDelaySeconds: 0' "$$rendered"; \
		grep -Fq 'successThreshold: 1' "$$rendered"; \
		grep -Fq 'timeoutSeconds: 2' "$$rendered"; \
		grep -Fq 'kind: ServiceMonitor' "$$rendered"; \
		grep -Fq '    - port: "1-metrics"' "$$rendered"; \
		grep -Fq 'scrapeTimeout: "10s"' "$$rendered"; \
		grep -Fq 'kind: NetworkPolicy' "$$rendered"; \
		grep -Fq 'kubernetes.io/metadata.name: monitoring' "$$rendered"; \
		grep -Fq 'targetLabel: node' "$$rendered"; \
		grep -Fq 'targetLabel: cluster' "$$rendered"; \
		grep -Fq 'replacement: "oncache"' "$$rendered"; \
		grep -Fq 'kind: PrometheusRule' "$$rendered"; \
		grep -Fq 'release: prometheus' "$$rendered"; \
		grep -Fq 'FNCacheAgentNotReady' "$$rendered"; \
		grep -Fq 'FNCacheBPFAdjustmentError' "$$rendered"; \
		grep -Fq 'oncache_agent_failure_timestamp_seconds' "$$rendered"; \
		grep -Fq 'oncache_agent_ready{cluster=~' "$$rendered"; \
		"$(HELM)" template oncache "$(CHART_DIR)" \
			--set metrics.enabled=true \
			--set metrics.serviceMonitor.enabled=true \
			--set monitoring.clusterName=cluster-west >"$$rendered"; \
		grep -Fq 'replacement: "cluster-west"' "$$rendered"; \
		long_release="$$(printf '%063d' 0 | tr '0' 'a')"; \
		long_dashboard_name="$$(printf '%s' "$$long_release" | cut -c 1-52)-dashboards"; \
		"$(HELM)" template oncache "$(CHART_DIR)" \
			--set-string "fullnameOverride=$$long_release" \
			--set monitoring.dashboards.enabled=true >"$$rendered"; \
		grep -Fq "name: $$long_release" "$$rendered"; \
		grep -Fq "name: $$long_dashboard_name" "$$rendered"; \
		"$(HELM)" template oncache "$(CHART_DIR)" \
			--set config.server.listenAddress=:9191 \
			--set metrics.port=9191 \
			--set metrics.enabled=true \
			--set metrics.service.enabled=false >"$$rendered"; \
		if grep -Fxq 'kind: Service' "$$rendered"; then \
			echo "expected metrics.service.enabled=false to suppress the Service"; \
			exit 1; \
		fi; \
		if "$(HELM)" template oncache "$(CHART_DIR)" \
			--set metrics.enabled=true \
			--set metrics.service.enabled=false \
			--set metrics.serviceMonitor.enabled=true >"$$observability_error" 2>&1; then \
			echo "expected ServiceMonitor without a Service to fail Helm rendering"; \
			exit 1; \
		fi; \
		grep -Fq 'metrics.serviceMonitor.enabled requires metrics.service.enabled=true' "$$observability_error"; \
		if "$(HELM)" template oncache "$(CHART_DIR)" \
			--set metrics.serviceMonitor.enabled=true \
			--set metrics.service.enabled=true >"$$observability_error" 2>&1; then \
			echo "expected ServiceMonitor without Agent metrics to fail Helm rendering"; \
			exit 1; \
		fi; \
		grep -Fq 'metrics.serviceMonitor.enabled requires metrics.enabled=true' "$$observability_error"; \
		"$(HELM)" template oncache "$(CHART_DIR)" \
			--set 'config.server.listenAddress=[::1]:9191' \
			--set metrics.port=9191 >/dev/null; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set config.server.listenAddress=:9191 \
		--set metrics.port=9090 \
		--set metrics.enabled=true >/dev/null 2>&1; then \
		echo "expected mismatched HTTP ports to fail Helm rendering"; \
		exit 1; \
	fi; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set metrics.port=0 >/dev/null 2>&1; then \
		echo "expected metrics.port=0 to fail Helm rendering"; \
		exit 1; \
	fi; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set agent.enabled=false \
		--set metrics.networkPolicy.enabled=true \
		--set metrics.port=0 >/dev/null 2>&1; then \
		echo "expected invalid metrics.port to fail when NetworkPolicy is enabled"; \
		exit 1; \
	fi; \
	for invalid_port_name in 1234 HTTP a--b this-port-name-is-too-long; do \
		if "$(HELM)" template oncache "$(CHART_DIR)" \
			--set-string "metrics.serviceMonitor.port=$$invalid_port_name" >/dev/null 2>&1; then \
			echo "expected invalid named port '$$invalid_port_name' to fail Helm rendering"; \
			exit 1; \
		fi; \
	done; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set-string 'metrics.serviceMonitor.port=' >/dev/null 2>&1; then \
		echo "expected an empty named port to fail Helm rendering"; \
		exit 1; \
	fi; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set config.server.listenAddress=::1 \
		--set metrics.port=1 >/dev/null 2>&1; then \
		echo "expected raw IPv6 listen address without a port to fail Helm rendering"; \
		exit 1; \
	fi; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set rbac.create=false >"$$rbac_error" 2>&1; then \
		echo "expected rbac.create=false without rbac.serviceAccountName to fail Helm rendering"; \
		exit 1; \
	fi; \
	grep -Fq 'rbac.serviceAccountName is required when rbac.create=false' "$$rbac_error"; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set rbac.create=false \
		--set-string 'rbac.serviceAccountName= ' >"$$rbac_error" 2>&1; then \
		echo "expected whitespace-only rbac.serviceAccountName to fail Helm rendering"; \
		exit 1; \
	fi; \
	grep -Fq 'rbac.serviceAccountName is required when rbac.create=false' "$$rbac_error"; \
	if "$(HELM)" template oncache "$(CHART_DIR)" \
		--set agent.enabled=false \
		--set rbac.create=false >"$$rbac_error" 2>&1; then \
		echo "expected disabled agent with invalid RBAC configuration to fail Helm rendering"; \
		exit 1; \
	fi; \
	grep -Fq 'rbac.serviceAccountName is required when rbac.create=false' "$$rbac_error"; \
	"$(HELM)" template oncache "$(CHART_DIR)" \
		--set rbac.create=false \
		--set rbac.serviceAccountName=external-oncache >"$$rendered"; \
	grep -Fq 'serviceAccountName: external-oncache' "$$rendered"; \
	if grep -Fxq 'kind: ServiceAccount' "$$rendered"; then \
		echo "expected external ServiceAccount mode not to render a ServiceAccount"; \
		exit 1; \
	fi

clean:
	rm -f "$(TARGET)" "$(BEHAVIOR_TARGET)"

-include Makefile.m3e2e
-include Makefile.m4e2e
