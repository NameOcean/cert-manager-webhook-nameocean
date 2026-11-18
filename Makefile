GO ?= go
IMAGE ?= ghcr.io/nameocean/cert-manager-webhook-nameocean
TAG ?= dev
LOCALBIN := $(CURDIR)/bin
ENVTEST := $(LOCALBIN)/setup-envtest
ENVTEST_VERSION ?= release-0.22
ENVTEST_K8S_VERSION ?= 1.35.0

.PHONY: test conformance build chart-lint clean

## unit tests, no cluster needed
test:
	$(GO) vet ./...
	$(GO) test ./...

## cert-manager's DNS-01 conformance suite on envtest (fake API, or the real one with
## NAMEOCEAN_API_KEY and TEST_ZONE_NAME set)
conformance: $(ENVTEST)
	@assets=$$("$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path) && \
	TEST_ASSET_ETCD=$$assets/etcd TEST_ASSET_KUBE_APISERVER=$$assets/kube-apiserver TEST_ASSET_KUBECTL=$$assets/kubectl \
	$(GO) test -tags conformance -count=1 -v -run TestConformance .

$(ENVTEST):
	mkdir -p $(LOCALBIN)
	GOBIN=$(LOCALBIN) $(GO) install sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION)

build:
	docker build -t $(IMAGE):$(TAG) .

chart-lint:
	helm lint deploy/cert-manager-webhook-nameocean

## envtest's binaries are read-only
clean:
	chmod -R u+w bin 2>/dev/null || true
	rm -rf bin
