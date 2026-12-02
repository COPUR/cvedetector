package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/huseyinbabal/cvedetector/apps/api/internal/matcher"
	"github.com/huseyinbabal/cvedetector/pkg/feed"
)

func TestExtractImagesFromRepo(t *testing.T) {
	dir := t.TempDir()
	df := `
ARG GOLANG_VER=1.27.1-alpine
FROM --platform=linux/amd64 golang:${GOLANG_VER} AS build
FROM build AS stage2
FROM gcr.io/distroless/static-debian12:nonroot
USER 65532
`
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}
	k8sDir := filepath.Join(dir, "deploy")
	if err := os.MkdirAll(k8sDir, 0o755); err != nil {
		t.Fatal(err)
	}
	yml := `
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: proxy
          image: nginx:1.25.0
        - name: dynamic
          image: "${DYNAMIC_IMG}"
        - name: helm
          image: "{{ .Values.image }}"
`
	if err := os.WriteFile(filepath.Join(k8sDir, "apps.yaml"), []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	// Ignored directory must be skipped
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "Dockerfile"), []byte("FROM evil:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	occs, err := extractImagesFromRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(occs))
	for i, o := range occs {
		got[i] = o.RawImage
	}
	want := []string{
		"golang:1.27.1-alpine",
		"gcr.io/distroless/static-debian12:nonroot",
		"nginx:1.25.0",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestScanHTTPHandlerAndFailOnPolicy(t *testing.T) {
	products := []feed.Product{
		{
			ID:     "nginx",
			Name:   "nginx",
			Images: []string{"docker.io/library/nginx"},
		},
	}
	vulns := map[string][]feed.Vuln{
		"nginx": {
			{
				ID:       "CVE-2024-9999",
				Severity: feed.SeverityCritical,
				CVSS:     9.8,
				KEV:      true,
				Affected: []feed.Range{{LT: "1.27.0"}},
			},
		},
	}
	fc := &feedCatalog{
		Index: feed.Index{
			SchemaVersion: 1,
			GeneratedAt:   time.Now().UTC(),
			Products:      products,
		},
		Catalog:    matcher.NewCatalog(products, vulns),
		Meta:       map[string]map[string]vulnMeta{"nginx": {"CVE-2024-9999": {ID: "CVE-2024-9999", Severity: "CRITICAL", CVSS: 9.8, KEV: true}}},
		TotalVulns: 1,
	}
	srv := &liveServer{fc: fc}
	h := srv.routes()

	// Vulnerable nginx -> blocking FAIL
	body, _ := json.Marshal(scanRequest{Images: []string{"nginx:1.25.0"}, FailOn: []string{"CRITICAL", "KEV"}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scan", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", rec.Code)
	}
	var rep ScanReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Passed || rep.Summary.BlockingCount != 1 || rep.Summary.KEV != 1 {
		t.Fatalf("expected failed scan with 1 blocking KEV finding, got %+v", rep.Summary)
	}

	// Patched nginx -> PASS
	bodyOK, _ := json.Marshal(scanRequest{Images: []string{"nginx:1.27.2"}, FailOn: []string{"CRITICAL", "KEV"}})
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/scan", bytes.NewReader(bodyOK))
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	var repOK ScanReport
	if err := json.Unmarshal(recOK.Body.Bytes(), &repOK); err != nil {
		t.Fatal(err)
	}
	if !repOK.Passed || repOK.Summary.VulnsTotal != 0 {
		t.Fatalf("expected clean pass, got %+v", repOK.Summary)
	}
}
