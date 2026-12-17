package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDomainValidation(t *testing.T) {
	good := []string{"example.com", "sub.example.com.br", "a-b.example.org"}
	bad := []string{"-h", "--profile", "example", "exa mple.com", "example.com;id", "../etc", ".example.com", "example-.com"}
	for _, d := range good {
		if !domainRe.MatchString(d) {
			t.Errorf("expected valid: %s", d)
		}
	}
	for _, d := range bad {
		if domainRe.MatchString(d) {
			t.Errorf("expected invalid: %s", d)
		}
	}
}

func TestExtractDomainFromID(t *testing.T) {
	cases := map[string]string{
		"recon-example.com-2026-01-31":                "example.com",
		"recon-a-b.example.com-2026-01-31-150405":     "a-b.example.com",
		"recon-example.com-2026-01-31-150405-n1":      "example.com",
		"recon-a-b.example.com-2026-01-31-150405-n12": "a-b.example.com",
	}
	for id, want := range cases {
		if got := extractDomainFromID(id); got != want {
			t.Errorf("%s: got %s want %s", id, got, want)
		}
	}
}

func newTestServer(t *testing.T, token string) (*server, string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-recon.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &server{cfg: config{OutputDir: dir, Token: token, MaxConcurrent: 1, ReconScript: script},
		running: map[string]*exec.Cmd{}}, dir
}

func TestLoadConfigRequiresToken(t *testing.T) {
	t.Setenv("ECHO_API_TOKEN", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when ECHO_API_TOKEN is empty")
	}
	t.Setenv("ECHO_API_TOKEN", "   ")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when ECHO_API_TOKEN is whitespace")
	}
	t.Setenv("ECHO_API_TOKEN", "  s3cret  ")
	t.Setenv("OUTPUT_DIR", t.TempDir())
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Token != "s3cret" {
		t.Fatalf("expected trimmed token, got %q", cfg.Token)
	}
}

func TestAuthAndValidation(t *testing.T) {
	// Even if constructed directly without a token, auth must fail closed.
	emptySrv, _ := newTestServer(t, "")
	for _, hdr := range []struct{ k, v string }{
		{"", ""},
		{"Authorization", "Bearer "},
		{"X-API-Key", ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/scans", nil)
		if hdr.k != "" {
			req.Header.Set(hdr.k, hdr.v)
		}
		rr := httptest.NewRecorder()
		emptySrv.routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when server token is empty (%s=%q), got %d", hdr.k, hdr.v, rr.Code)
		}
	}

	s, dir := newTestServer(t, "s3cret")
	h := s.routes()

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health without token, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/scans", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/scans", nil)
	req.Header.Set("Authorization", "s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer prefix, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/scans", nil)
	req.Header.Set("X-API-Key", "s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with X-API-Key, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"-h"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for argument-like domain, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"example.com","profile":"quick","raio_x":"initial","report_lang":"en"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rr.Code, rr.Body.String())
	}

	s2, _ := newTestServer(t, "s3cret")
	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"presales.example","profile":"presales"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	s2.routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for presales, got %d: %s", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"example.com","profile":"fast"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown profile, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"other.example","raio_x":"nope"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown raio_x, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/scans/..%2f..%2fetc", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
		t.Fatalf("expected 400/404 for traversal, got %d", rr.Code)
	}
	_ = dir
}

func startExampleScan(t *testing.T, h http.Handler, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"example.com","profile":"passive","format":"none"}`))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestRelativeOutputDirPassedAbsolute(t *testing.T) {
	root := t.TempDir()
	absOut := filepath.Join(root, "out")
	if err := os.Mkdir(absOut, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(root, "probe.txt")
	script := filepath.Join(root, "fake-recon.sh")
	scriptSrc := `#!/bin/sh
{
  echo "pwd=$(pwd)"
  echo "args=$*"
} > "$PROBE_LOG"
exit 0
`
	if err := os.WriteFile(script, []byte(scriptSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, absOut)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.IsAbs(rel) {
		t.Skip("cannot construct a relative output path from the test cwd")
	}

	s := &server{
		cfg:     config{OutputDir: rel, Token: "s3cret", MaxConcurrent: 1, ReconScript: script},
		running: map[string]*exec.Cmd{},
	}
	t.Setenv("PROBE_LOG", probe)
	rr := startExampleScan(t, s.routes(), "s3cret")
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	var raw []byte
	for time.Now().Before(deadline) {
		raw, err = os.ReadFile(probe)
		if err == nil && len(raw) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("probe log not written: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "args=") || !strings.Contains(text, absOut) {
		t.Fatalf("expected absolute --output %q in child args, probe=%q", absOut, text)
	}
	if strings.Contains(text, filepath.Join(absOut, "out")) {
		t.Fatalf("output path was nested: %s", text)
	}
}

func TestScanIDUniqueWhenDirectoryExists(t *testing.T) {
	s, dir := newTestServer(t, "s3cret")
	s.cfg.MaxConcurrent = 2
	frozen := time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return frozen }
	existing := "recon-example.com-2026-11-26-150000"
	if err := os.Mkdir(filepath.Join(dir, existing), 0o755); err != nil {
		t.Fatal(err)
	}
	rr := startExampleScan(t, s.routes(), "s3cret")
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	var st scanStatus
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.ID == existing {
		t.Fatalf("reused existing scan id %s", st.ID)
	}
	if st.ID != existing+"-n1" {
		t.Fatalf("got id %s, want %s-n1", st.ID, existing)
	}
	if !scanIDRe.MatchString(st.ID) {
		t.Fatalf("new id %s does not match scanIDRe", st.ID)
	}
}

func TestScanIDUniqueAfterQuickRetry(t *testing.T) {
	s, dir := newTestServer(t, "s3cret")
	s.cfg.MaxConcurrent = 2
	frozen := time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return frozen }

	rr1 := startExampleScan(t, s.routes(), "s3cret")
	if rr1.Code != http.StatusAccepted {
		t.Fatalf("first start: expected 202, got %d: %s", rr1.Code, rr1.Body.String())
	}
	var st1 scanStatus
	if err := json.Unmarshal(rr1.Body.Bytes(), &st1); err != nil {
		t.Fatal(err)
	}
	// Simulate a scan that finished in the same second: drop from running, leave the dir
	// (the fake script exits immediately; wait until it is gone from s.running).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		_, still := s.running[st1.ID]
		s.mu.Unlock()
		if !still {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.MkdirAll(filepath.Join(dir, st1.ID), 0o755); err != nil {
		t.Fatal(err)
	}

	rr2 := startExampleScan(t, s.routes(), "s3cret")
	if rr2.Code != http.StatusAccepted {
		t.Fatalf("retry: expected 202, got %d: %s", rr2.Code, rr2.Body.String())
	}
	var st2 scanStatus
	if err := json.Unmarshal(rr2.Body.Bytes(), &st2); err != nil {
		t.Fatal(err)
	}
	if st2.ID == st1.ID {
		t.Fatalf("retry reused scan id %s", st2.ID)
	}
	if extractDomainFromID(st2.ID) != "example.com" {
		t.Fatalf("domain parse of %s failed", st2.ID)
	}
	_ = dir
}

func TestRaioXEndpoint(t *testing.T) {
	s, dir := newTestServer(t, "s3cret")
	id := "recon-example.com-2026-12-04-120000"
	scan := filepath.Join(dir, id)
	if err := os.MkdirAll(scan, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("{\"schema\":\"echo-raio-x\",\"status\":\"running\"}\n")
	if err := os.WriteFile(filepath.Join(scan, "raio-x.json"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/scans/"+id+"/raio-x", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	rr := httptest.NewRecorder()
	s.routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control: %q", rr.Header().Get("Cache-Control"))
	}
	if !strings.Contains(rr.Body.String(), `"running"`) {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestSkipDehashedFlagAndValidation(t *testing.T) {
	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(root, "probe.txt")
	script := filepath.Join(root, "fake-recon.sh")
	scriptSrc := "#!/bin/sh\necho \"$*\" > \"$PROBE_LOG\"\nexit 0\n"
	if err := os.WriteFile(script, []byte(scriptSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &server{
		cfg:     config{OutputDir: outDir, Token: "s3cret", MaxConcurrent: 2, ReconScript: script},
		running: map[string]*exec.Cmd{},
	}
	h := s.routes()

	// Invalid type for skip_dehashed must return 400.
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"example.com","skip_dehashed":"yes"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-bool skip_dehashed, got %d: %s", rr.Code, rr.Body.String())
	}

	readProbe := func() string {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if raw, err := os.ReadFile(probe); err == nil && len(raw) > 0 {
				return string(raw)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("probe log not written")
		return ""
	}

	t.Setenv("PROBE_LOG", probe)
	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"example.com","profile":"quick","skip_dehashed":true}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := readProbe(); !strings.Contains(got, "--skip-dehashed") {
		t.Fatalf("expected --skip-dehashed in child args, got %q", got)
	}

	// Without skip_dehashed, --skip-dehashed must not be forwarded.
	_ = os.Remove(probe)
	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{"domain":"other.example","profile":"quick"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := readProbe(); strings.Contains(got, "--skip-dehashed") {
		t.Fatalf("did not expect --skip-dehashed in child args, got %q", got)
	}
}
