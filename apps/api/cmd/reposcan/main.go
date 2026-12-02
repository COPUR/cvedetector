// Command reposcan stands up a standalone zero-DB cvedetector governance HTTP
// service and pre-push repository scanner reusing upstream feed, imageref,
// and matcher packages.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/huseyinbabal/cvedetector/apps/api/internal/matcher"
	"github.com/huseyinbabal/cvedetector/pkg/feed"
	"github.com/huseyinbabal/cvedetector/pkg/imageref"
)

const defaultFeedURL = "https://raw.githubusercontent.com/huseyinbabal/cvedetector/data/"

type vulnMeta struct {
	ID       string
	Severity string
	CVSS     float64
	EPSS     float64
	KEV      bool
	Summary  string
}

type feedCatalog struct {
	Index       feed.Index
	Catalog     *matcher.Catalog
	Meta        map[string]map[string]vulnMeta // productID -> vulnID -> meta
	TotalVulns  int
	LoadedAt    time.Time
	FeedBaseURL string
}

type ImageOccurrence struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	RawImage string `json:"raw_image"`
	Source   string `json:"source"` // dockerfile | kubernetes_yaml
}

type CVEFinding struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	CVSS     float64 `json:"cvss,omitempty"`
	EPSS     float64 `json:"epss,omitempty"`
	KEV      bool    `json:"kev,omitempty"`
	FixedIn  string  `json:"fixed_in,omitempty"`
	Blocking bool    `json:"blocking"`
	Summary  string  `json:"summary,omitempty"`
}

type ScannedImage struct {
	File       string       `json:"file"`
	Line       int          `json:"line"`
	RawImage   string       `json:"raw_image"`
	Normalized string       `json:"normalized"`
	Repository string       `json:"repository"`
	Tag        string       `json:"tag"`
	Product    string       `json:"product,omitempty"`
	Version    string       `json:"version,omitempty"`
	Status     string       `json:"status"`
	Findings   []CVEFinding `json:"findings,omitempty"`
}

type ScanSummary struct {
	ImagesTotal   int `json:"images_total"`
	Matched       int `json:"matched"`
	Approximate   int `json:"approximate"`
	NoVersion     int `json:"no_version"`
	Unknown       int `json:"unknown"`
	VulnsTotal    int `json:"vulns_total"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	KEV           int `json:"kev"`
	BlockingCount int `json:"blocking_count"`
}

type ScanReport struct {
	RepoPath  string         `json:"repo_path,omitempty"`
	ScannedAt time.Time      `json:"scanned_at"`
	FeedGenAt time.Time      `json:"feed_generated_at"`
	FailOn    []string       `json:"fail_on"`
	Passed    bool           `json:"passed"`
	Summary   ScanSummary    `json:"summary"`
	Images    []ScannedImage `json:"images"`
}

type scanRequest struct {
	RepoPath string   `json:"repo_path"`
	Images   []string `json:"images"`
	FailOn   []string `json:"fail_on"`
}

type liveServer struct {
	mu      sync.RWMutex
	fc      *feedCatalog
	feedURL string
	cache   string
	log     *slog.Logger
}

func defaultCacheDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "cvedetector-feed")
	}
	return filepath.Join(home, ".cache", "cvedetector-feed")
}

func parseFailOn(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func loadFeed(ctx context.Context, feedURL, cacheDir string) (*feedCatalog, error) {
	if !strings.HasSuffix(feedURL, "/") {
		feedURL += "/"
	}
	if err := os.MkdirAll(filepath.Join(cacheDir, "v1", "products"), 0o755); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 45 * time.Second}
	idxBytes, err := fetchWithCache(ctx, client, feedURL+"v1/index.json", filepath.Join(cacheDir, "v1", "index.json"), "")
	if err != nil {
		return nil, fmt.Errorf("load feed index: %w", err)
	}
	var idx feed.Index
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return nil, fmt.Errorf("decode feed index: %w", err)
	}
	if idx.SchemaVersion != feed.SchemaVersion {
		return nil, fmt.Errorf("unsupported schemaVersion %d", idx.SchemaVersion)
	}

	epssScores := map[string]float64{}
	if idx.EPSS != nil && idx.EPSS.Path != "" {
		if b, err := fetchWithCache(ctx, client, feedURL+"v1/"+idx.EPSS.Path, filepath.Join(cacheDir, "v1", idx.EPSS.Path), idx.EPSS.SHA256); err == nil {
			var ef feed.EPSSFile
			if json.Unmarshal(b, &ef) == nil {
				epssScores = ef.Scores
			}
		}
	}

	vulnsByProduct := make(map[string][]feed.Vuln, len(idx.Products))
	meta := make(map[string]map[string]vulnMeta, len(idx.Products))
	totalVulns := 0
	for _, p := range idx.Products {
		shardBytes, err := fetchWithCache(ctx, client, feedURL+"v1/"+p.Shard, filepath.Join(cacheDir, "v1", p.Shard), p.SHA256)
		if err != nil {
			return nil, fmt.Errorf("load shard %s: %w", p.ID, err)
		}
		var sh feed.Shard
		if err := json.Unmarshal(shardBytes, &sh); err != nil {
			return nil, fmt.Errorf("decode shard %s: %w", p.ID, err)
		}
		m := make(map[string]vulnMeta, len(sh.Vulns))
		for i := range sh.Vulns {
			if e, ok := epssScores[sh.Vulns[i].ID]; ok {
				sh.Vulns[i].EPSS = e
			}
			m[sh.Vulns[i].ID] = vulnMeta{
				ID:       sh.Vulns[i].ID,
				Severity: sh.Vulns[i].Severity,
				CVSS:     sh.Vulns[i].CVSS,
				EPSS:     sh.Vulns[i].EPSS,
				KEV:      sh.Vulns[i].KEV,
				Summary:  sh.Vulns[i].Summary,
			}
		}
		vulnsByProduct[p.ID] = sh.Vulns
		meta[p.ID] = m
		totalVulns += len(sh.Vulns)
	}

	return &feedCatalog{
		Index:       idx,
		Catalog:     matcher.NewCatalog(idx.Products, vulnsByProduct),
		Meta:        meta,
		TotalVulns:  totalVulns,
		LoadedAt:    time.Now().UTC(),
		FeedBaseURL: feedURL,
	}, nil
}

func fetchWithCache(ctx context.Context, client *http.Client, remoteURL, cachePath, expectedSHA string) ([]byte, error) {
	if expectedSHA != "" {
		if b, err := os.ReadFile(cachePath); err == nil && sha256Hex(b) == expectedSHA {
			return b, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, remoteURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "copur-cvedetector-reposcan/1.0")
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			body, rerr := io.ReadAll(resp.Body)
			if rerr == nil {
				if expectedSHA != "" && sha256Hex(body) != expectedSHA {
					return nil, fmt.Errorf("sha256 mismatch for %s", remoteURL)
				}
				_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
				_ = os.WriteFile(cachePath, body, 0o644)
				return body, nil
			}
		}
	}
	// Fallback cleanly to disk cache if upstream is unreachable offline
	if b, rerr := os.ReadFile(cachePath); rerr == nil {
		if expectedSHA == "" || sha256Hex(b) == expectedSHA {
			return b, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("GET %s failed without cached copy", remoteURL)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var (
	skipDirs = map[string]bool{
		".git": true, "node_modules": true, "build": true, "target": true,
		"dist": true, ".venv": true, ".cache": true, ".gradle": true,
		".contracts": true, ".spec": true, "bin": true, "vendor": true,
	}
	reDockerFrom = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?`)
	reYAMLImage  = regexp.MustCompile(`^\s*(?:-\s*)?image\s*:\s*['"]?([^'"#\s]+)['"]?`)
	reDockerArg  = regexp.MustCompile(`(?i)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=([^\s#]+)`)
)

func isDockerfileName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile")
}

func isYAMLName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

func extractImagesFromRepo(repoRoot string) ([]ImageOccurrence, error) {
	info, err := os.Stat(repoRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("repo path %q is not a directory", repoRoot)
	}
	var out []ImageOccurrence
	if _, gerr := os.Stat(filepath.Join(repoRoot, ".git")); gerr == nil {
		cmd := exec.Command("git", "-C", repoRoot, "ls-files", "-z")
		if raw, cerr := cmd.Output(); cerr == nil {
			for _, part := range bytes.Split(raw, []byte{0}) {
				if len(part) == 0 {
					continue
				}
				rel := filepath.ToSlash(string(part))
				name := filepath.Base(rel)
				abs := filepath.Join(repoRoot, filepath.FromSlash(rel))
				switch {
				case isDockerfileName(name):
					if b, rerr := os.ReadFile(abs); rerr == nil {
						out = append(out, parseDockerfileImages(rel, b)...)
					}
				case isYAMLName(name):
					if b, rerr := os.ReadFile(abs); rerr == nil {
						out = append(out, parseYAMLImages(rel, b)...)
					}
				}
			}
			sortOccurrences(out)
			return out, nil
		}
	}
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			if skipDirs[name] && path != repoRoot {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(repoRoot, path)
		rel = filepath.ToSlash(rel)
		switch {
		case isDockerfileName(name):
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			out = append(out, parseDockerfileImages(rel, b)...)
		case isYAMLName(name):
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			out = append(out, parseYAMLImages(rel, b)...)
		}
		return nil
	})
	sortOccurrences(out)
	return out, err
}

func sortOccurrences(out []ImageOccurrence) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
}

func parseDockerfileImages(relPath string, data []byte) []ImageOccurrence {
	var out []ImageOccurrence
	stages := map[string]bool{}
	args := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if am := reDockerArg.FindStringSubmatch(line); am != nil {
			args[am[1]] = strings.Trim(am[2], `"'`)
			continue
		}
		m := reDockerFrom.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		img := strings.TrimSpace(m[1])
		if len(m) >= 3 && m[2] != "" {
			stages[strings.ToLower(strings.TrimSpace(m[2]))] = true
		}
		lower := strings.ToLower(img)
		if lower == "scratch" || stages[lower] {
			continue
		}
		for k, v := range args {
			img = strings.ReplaceAll(img, "${"+k+"}", v)
			img = strings.ReplaceAll(img, "$"+k, v)
		}
		if strings.Contains(img, "$") {
			continue
		}
		out = append(out, ImageOccurrence{File: relPath, Line: lineNo, RawImage: img, Source: "dockerfile"})
	}
	return out
}

func parseYAMLImages(relPath string, data []byte) []ImageOccurrence {
	var out []ImageOccurrence
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := reYAMLImage.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		img := strings.TrimSpace(m[1])
		// Ignore workflow placeholder strings, Helm/Go templates, boolean/enum non-image fields
		if img == "" || strings.Contains(img, "{{") || strings.Contains(img, "$") ||
			img == "true" || img == "false" || img == "null" {
			continue
		}
		// Must look like an image reference (`name:tag`, `org/name`, or `@sha256`) unless under k8s/helm
		if !strings.ContainsAny(img, ":/@") {
			continue
		}
		out = append(out, ImageOccurrence{File: relPath, Line: lineNo, RawImage: img, Source: "kubernetes_yaml"})
	}
	return out
}

func scanOccurrences(fc *feedCatalog, occs []ImageOccurrence, repoPath string, failOn []string) ScanReport {
	failSet := map[string]bool{}
	for _, f := range failOn {
		failSet[strings.ToUpper(strings.TrimSpace(f))] = true
	}
	rep := ScanReport{
		RepoPath:  repoPath,
		ScannedAt: time.Now().UTC(),
		FeedGenAt: fc.Index.GeneratedAt,
		FailOn:    failOn,
		Passed:    true,
		Images:    make([]ScannedImage, 0, len(occs)),
	}
	for _, occ := range occs {
		ref := imageref.Parse(occ.RawImage)
		res := fc.Catalog.Match(ref.Repository, ref.Tag)
		imgOut := ScannedImage{
			File:       occ.File,
			Line:       occ.Line,
			RawImage:   occ.RawImage,
			Normalized: ref.String(),
			Repository: ref.Repository,
			Tag:        ref.Tag,
			Product:    res.Product,
			Version:    res.Version,
			Status:     res.Status,
		}
		rep.Summary.ImagesTotal++
		switch res.Status {
		case matcher.StatusMatched:
			rep.Summary.Matched++
		case matcher.StatusApproximate:
			rep.Summary.Approximate++
		case matcher.StatusNoVersion:
			rep.Summary.NoVersion++
		default:
			rep.Summary.Unknown++
		}
		pMeta := fc.Meta[res.Product]
		for _, f := range res.Findings {
			m := pMeta[f.VulnID]
			sev := strings.ToUpper(m.Severity)
			if sev == "" {
				sev = feed.SeverityUnknown
			}
			blocking := failSet[sev] || (m.KEV && failSet["KEV"])
			imgOut.Findings = append(imgOut.Findings, CVEFinding{
				ID:       f.VulnID,
				Severity: sev,
				CVSS:     m.CVSS,
				EPSS:     m.EPSS,
				KEV:      m.KEV,
				FixedIn:  f.FixedIn,
				Blocking: blocking,
				Summary:  m.Summary,
			})
			rep.Summary.VulnsTotal++
			switch sev {
			case feed.SeverityCritical:
				rep.Summary.Critical++
			case feed.SeverityHigh:
				rep.Summary.High++
			case feed.SeverityMedium:
				rep.Summary.Medium++
			case feed.SeverityLow:
				rep.Summary.Low++
			}
			if m.KEV {
				rep.Summary.KEV++
			}
			if blocking {
				rep.Summary.BlockingCount++
				rep.Passed = false
			}
		}
		sort.Slice(imgOut.Findings, func(i, j int) bool {
			ri, rj := feed.SeverityRank(imgOut.Findings[i].Severity), feed.SeverityRank(imgOut.Findings[j].Severity)
			if ri != rj {
				return ri > rj
			}
			return imgOut.Findings[i].ID < imgOut.Findings[j].ID
		})
		rep.Images = append(rep.Images, imgOut)
	}
	return rep
}

func (s *liveServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	fc := s.fc
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"products":     len(fc.Index.Products),
		"vulns":        fc.TotalVulns,
		"generated_at": fc.Index.GeneratedAt,
		"loaded_at":    fc.LoadedAt,
	})
}

func (s *liveServer) handleFeed(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	fc := s.fc
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, fc.Index)
}

func (s *liveServer) handleScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json request"})
		return
	}
	failOn := req.FailOn
	if len(failOn) == 0 {
		failOn = []string{"CRITICAL", "KEV"}
	}
	var occs []ImageOccurrence
	for i, img := range req.Images {
		occs = append(occs, ImageOccurrence{File: "<request>", Line: i + 1, RawImage: img, Source: "request"})
	}
	if req.RepoPath != "" {
		extracted, err := extractImagesFromRepo(req.RepoPath)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		occs = append(occs, extracted...)
	}
	s.mu.RLock()
	fc := s.fc
	s.mu.RUnlock()
	rep := scanOccurrences(fc, occs, req.RepoPath, failOn)
	writeJSON(w, http.StatusOK, rep)
}

func (s *liveServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/v1/feed", s.handleFeed)
	mux.HandleFunc("POST /api/v1/scan", s.handleScan)
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func scanViaAPI(ctx context.Context, apiBase, repoPath string, failOn []string) (ScanReport, error) {
	payload, _ := json.Marshal(scanRequest{RepoPath: repoPath, FailOn: failOn})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiBase, "/")+"/api/v1/scan", bytes.NewReader(payload))
	if err != nil {
		return ScanReport{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return ScanReport{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return ScanReport{}, fmt.Errorf("api scan HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var rep ScanReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		return ScanReport{}, err
	}
	return rep, nil
}

func printReport(w io.Writer, rep ScanReport, format string) {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(w, "cvedetector [%s] repo=%s images=%d matched=%d approx=%d no_version=%d unknown=%d vulns=%d (CRIT=%d HIGH=%d KEV=%d blocking=%d)\n",
		status, rep.RepoPath, rep.Summary.ImagesTotal, rep.Summary.Matched, rep.Summary.Approximate,
		rep.Summary.NoVersion, rep.Summary.Unknown, rep.Summary.VulnsTotal, rep.Summary.Critical,
		rep.Summary.High, rep.Summary.KEV, rep.Summary.BlockingCount)
	for _, img := range rep.Images {
		fmt.Fprintf(w, "  - %s:%d  %s  status=%s", img.File, img.Line, img.RawImage, img.Status)
		if img.Product != "" {
			fmt.Fprintf(w, " product=%s version=%s findings=%d", img.Product, img.Version, len(img.Findings))
		}
		fmt.Fprintln(w)
		for _, f := range img.Findings {
			mark := ""
			if f.Blocking {
				mark = " [BLOCKING]"
			}
			kev := ""
			if f.KEV {
				kev = " KEV"
			}
			fmt.Fprintf(w, "      * %s (%s%s, fixedIn=%q)%s\n", f.ID, f.Severity, kev, f.FixedIn, mark)
		}
	}
}

func main() {
	var (
		serveAddr  = flag.String("serve", "", "listen address to run standing governance HTTP API (e.g. 127.0.0.1:28090)")
		repoPath   = flag.String("repo", "", "repository path to scan for Dockerfile and Kubernetes/YAML container images")
		apiURL     = flag.String("api", "", "running reposcan API base URL (e.g. http://127.0.0.1:28090)")
		feedURL    = flag.String("feed-url", envOr("FEED_URL", defaultFeedURL), "cvedetector feed base URL")
		cacheDir   = flag.String("cache-dir", defaultCacheDir(), "local cache directory for feed shards")
		failOnRaw  = flag.String("fail-on", "CRITICAL,KEV", "comma-separated severities or KEV to treat as blocking")
		format     = flag.String("format", "table", "output format: table or json")
		reportOnly = flag.Bool("report-only", false, "exit 0 even when blocking CVEs are found")
	)
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *serveAddr != "" {
		fc, err := loadFeed(ctx, *feedURL, *cacheDir)
		if err != nil {
			log.Error("failed to load cvedetector feed", "err", err)
			os.Exit(1)
		}
		srv := &liveServer{fc: fc, feedURL: *feedURL, cache: *cacheDir, log: log}
		httpSrv := &http.Server{
			Addr:              *serveAddr,
			Handler:           srv.routes(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		log.Info("cvedetector governance server listening", "addr", *serveAddr, "products", len(fc.Index.Products), "vulns", fc.TotalVulns)
		go func() {
			<-ctx.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shCtx)
		}()
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server exited", "err", err)
			os.Exit(1)
		}
		return
	}

	if *repoPath == "" {
		fmt.Fprintln(os.Stderr, "usage: cvedetector-scan --serve 127.0.0.1:28090  OR  cvedetector-scan --repo <path> [--api http://127.0.0.1:28090]")
		os.Exit(2)
	}
	absRepo, err := filepath.Abs(*repoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve repo path: %v\n", err)
		os.Exit(2)
	}
	failOn := parseFailOn(*failOnRaw)

	var rep ScanReport
	if *apiURL != "" {
		rep, err = scanViaAPI(ctx, *apiURL, absRepo, failOn)
	} else {
		var fc *feedCatalog
		fc, err = loadFeed(ctx, *feedURL, *cacheDir)
		if err == nil {
			var occs []ImageOccurrence
			occs, err = extractImagesFromRepo(absRepo)
			if err == nil {
				rep = scanOccurrences(fc, occs, absRepo, failOn)
			}
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		os.Exit(1)
	}
	printReport(os.Stdout, rep, *format)
	if !rep.Passed && !*reportOnly {
		os.Exit(1)
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
