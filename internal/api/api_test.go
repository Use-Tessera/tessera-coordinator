package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Use-Tessera/tessera-coordinator/internal/api"
	"github.com/Use-Tessera/tessera-coordinator/internal/audit"
	"github.com/Use-Tessera/tessera-coordinator/internal/coordinator"
	"github.com/Use-Tessera/tessera-coordinator/internal/submit"
	"github.com/Use-Tessera/tessera-coordinator/internal/testsigner"
)

const token = "app-token"

func server(t *testing.T, bs ...testsigner.Behaviour) (*httptest.Server, testsigner.Transcript) {
	t.Helper()
	tr := testsigner.Load(t, "../../testdata/transcript.json")
	co, err := coordinator.New(context.Background(), tr.Network, testsigner.Group(t, tr, bs...), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &api.Server{Coordinator: co, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, tr
}

func call(t *testing.T, srv *httptest.Server, method, path, auth string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv.URL+path, r)
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestSignReturnsTheSignedEnvelope(t *testing.T) {
	srv, tr := server(t)
	code, out := call(t, srv, "POST", "/v1/sign", token, map[string]any{"envelope": tr.Envelope})
	if code != http.StatusOK || out["envelope"] != tr.Aggregate.Envelope || out["hash"] != tr.Aggregate.Hash {
		t.Fatalf("status %d: %v", code, out)
	}
	if signers := out["signers"].([]any); len(signers) != 2 {
		t.Fatalf("want 2 signers, got %v", signers)
	}
}

func TestRefusalsAre403WithReasons(t *testing.T) {
	srv, tr := server(t, testsigner.Behaviour{Refuse: []string{"spends 500 native, more than per_transaction 100"}})
	code, out := call(t, srv, "POST", "/v1/sign", token, map[string]any{"envelope": tr.Envelope})
	refusals, _ := out["refusals"].(map[string]any)
	if code != http.StatusForbidden || len(refusals) != 1 {
		t.Fatalf("status %d: %v", code, out)
	}
}

func TestRequestsAreValidated(t *testing.T) {
	srv, tr := server(t)
	for name, c := range map[string]struct {
		auth string
		body any
		want int
	}{
		"no token":       {"", map[string]any{"envelope": tr.Envelope}, http.StatusUnauthorized},
		"wrong token":    {"nope", map[string]any{"envelope": tr.Envelope}, http.StatusUnauthorized},
		"empty body":     {token, map[string]any{}, http.StatusBadRequest},
		"not xdr":        {token, map[string]any{"envelope": "AAAA"}, http.StatusBadRequest},
		"submit, no rpc": {token, map[string]any{"envelope": tr.Envelope, "submit": true}, http.StatusNotImplemented},
	} {
		if code, out := call(t, srv, "POST", "/v1/sign", c.auth, c.body); code != c.want {
			t.Errorf("%s: status %d, want %d (%v)", name, code, c.want, out)
		}
	}
}

func TestGroupDescribesTheSigners(t *testing.T) {
	srv, tr := server(t)
	code, out := call(t, srv, "GET", "/v1/group", token, nil)
	if code != http.StatusOK || out["account"] != tr.Account || out["threshold"].(float64) != 2 {
		t.Fatalf("status %d: %v", code, out)
	}
	if signers := out["signers"].([]any); len(signers) != 3 {
		t.Fatalf("want 3 signers, got %d", len(signers))
	}
	if code, _ := call(t, srv, "GET", "/healthz", "", nil); code != http.StatusOK {
		t.Fatal("health check must not need a token")
	}
}

func TestTooFewSignersIs503(t *testing.T) {
	srv, tr := server(t, testsigner.Behaviour{Offline: true})
	if code, out := call(t, srv, "POST", "/v1/sign", token, map[string]any{"envelope": tr.Envelope}); code != http.StatusServiceUnavailable {
		t.Fatalf("status %d: %v", code, out)
	}
}

func authServer(t *testing.T, rpcLedger uint32) (*httptest.Server, testsigner.Transcript) {
	t.Helper()
	tr := testsigner.Load(t, "../../testdata/transcript.json")
	co, err := coordinator.New(context.Background(), tr.Network, testsigner.AuthGroup(t, tr), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &api.Server{Coordinator: co, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if rpcLedger > 0 {
		rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"sequence": rpcLedger}})
		}))
		t.Cleanup(rpc.Close)
		s.Submitter = submit.New(rpc.URL)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, tr
}

func TestAuthorizeSignsTheEntry(t *testing.T) {
	srv, tr := authServer(t, 0)
	code, out := call(t, srv, "POST", "/v1/authorize", token, map[string]any{"auth_entry": tr.Auth.Entry, "latest_ledger": tr.Auth.LatestLedger})
	if code != http.StatusOK || out["auth_entry"] != tr.Auth.Aggregate.AuthEntry || out["hash"] != tr.Auth.Aggregate.Hash {
		t.Fatalf("status %d: %v", code, out)
	}
}

func TestAuthorizeTrustsRPCOverTheCaller(t *testing.T) {
	// The caller understates the ledger; the coordinator asks RPC instead.
	srv, tr := authServer(t, 1_000)
	code, out := call(t, srv, "POST", "/v1/authorize", token, map[string]any{"auth_entry": tr.Auth.Entry, "latest_ledger": 5})
	if code != http.StatusOK || out["latest_ledger"].(float64) != 1_000 {
		t.Fatalf("status %d: %v", code, out)
	}
}

func TestAuthorizeValidatesRequests(t *testing.T) {
	srv, tr := authServer(t, 0)
	for name, c := range map[string]struct {
		body any
		want int
	}{
		"no entry":         {map[string]any{"latest_ledger": 1000}, http.StatusBadRequest},
		"no latest ledger": {map[string]any{"auth_entry": tr.Auth.Entry}, http.StatusBadRequest},
		"not xdr":          {map[string]any{"auth_entry": "AAAA", "latest_ledger": 1000}, http.StatusBadRequest},
	} {
		if code, out := call(t, srv, "POST", "/v1/authorize", token, c.body); code != c.want {
			t.Errorf("%s: status %d, want %d (%v)", name, code, c.want, out)
		}
	}
}

func TestRequestsAreTaggedAndCounted(t *testing.T) {
	srv, tr := server(t)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/sign", strings.NewReader(`{"envelope": "`+tr.Envelope+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Request-ID", "trace-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Request-ID") != "trace-123" {
		t.Fatal("request id not echoed")
	}
	call(t, srv, "GET", "/v1/group", "", nil)
	call(t, srv, "GET", "/v1/../../etc/passwd", "", nil)

	resp, err = http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, want := range []string{
		`tessera_coordinator_requests_total{route="/v1/sign",status="200"} 1`,
		`tessera_coordinator_requests_total{route="/v1/group",status="401"} 1`,
		`route="other"`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics lack %s:\n%s", want, body)
		}
	}
}

// Every route in Handler's doc comment must be described in api/openapi.yaml.
func TestOpenAPICoversEveryRoute(t *testing.T) {
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`(?m)^//\t(GET|POST) +(/\S+)`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 5 {
		t.Fatalf("found only %d routes in api.go", len(routes))
	}
	for _, r := range routes {
		method, path := strings.ToLower(r[1]), r[2]
		block := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(path) + `:\n((?:    .*\n|\n)*)`).FindStringSubmatch(string(spec))
		if block == nil || !strings.Contains(block[1], "    "+method+":") {
			t.Errorf("api/openapi.yaml does not describe %s %s", r[1], path)
		}
	}
}

func signWithKey(t *testing.T, srv *httptest.Server, key, envelope string) (int, map[string]any, bool) {
	t.Helper()
	body := `{"envelope": "` + envelope + `"}`
	req, _ := http.NewRequest("POST", srv.URL+"/v1/sign", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0, nil, false
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header.Get("Idempotent-Replayed") == "true"
}

func TestIdempotencyKeysReplayOneSession(t *testing.T) {
	srv, tr := server(t)
	code, first, replayed := signWithKey(t, srv, "pay-42", tr.Envelope)
	if code != http.StatusOK || replayed {
		t.Fatalf("status %d replayed %v: %v", code, replayed, first)
	}
	code, again, replayed := signWithKey(t, srv, "pay-42", tr.Envelope)
	if code != http.StatusOK || !replayed || again["session"] != first["session"] {
		t.Fatalf("retry ran a new session: %v vs %v", again, first)
	}
	// The same key with a different request is a client bug.
	if code, out, _ := signWithKey(t, srv, "pay-42", "AAAA"); code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %v", code, out)
	}
	// A different key is a different request.
	if _, other, replayed := signWithKey(t, srv, "pay-43", tr.Envelope); replayed || other["session"] == first["session"] {
		t.Fatal("distinct keys must not share a session")
	}
}

func TestConcurrentRetriesShareOneSession(t *testing.T) {
	srv, tr := server(t)
	sessions := make(chan any, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out, _ := signWithKey(t, srv, "burst", tr.Envelope)
			sessions <- out["session"]
		}()
	}
	wg.Wait()
	close(sessions)
	seen := map[any]bool{}
	for s := range sessions {
		seen[s] = true
	}
	if len(seen) != 1 {
		t.Fatalf("%d sessions for one key", len(seen))
	}
}

func TestRefusalsReplayButServerErrorsDoNot(t *testing.T) {
	srv, tr := server(t, testsigner.Behaviour{Refuse: []string{"too much"}})
	signWithKey(t, srv, "refused", tr.Envelope)
	if code, _, replayed := signWithKey(t, srv, "refused", tr.Envelope); code != http.StatusForbidden || !replayed {
		t.Fatalf("a refusal is an answer and should replay: %d %v", code, replayed)
	}

	down, tr := server(t, testsigner.Behaviour{Offline: true})
	signWithKey(t, down, "retry-me", tr.Envelope)
	if code, _, replayed := signWithKey(t, down, "retry-me", tr.Envelope); code != http.StatusServiceUnavailable || replayed {
		t.Fatalf("a 503 must be retried, not replayed: %d %v", code, replayed)
	}
}

const operatorToken = "operator-token"

func auditServer(t *testing.T, opToken string) (*httptest.Server, string, *audit.Log) {
	t.Helper()
	tr := testsigner.Load(t, "../../testdata/transcript.json")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	co, err := coordinator.New(context.Background(), tr.Network, testsigner.Group(t, tr), log)
	if err != nil {
		t.Fatal(err)
	}
	s := &api.Server{
		Coordinator:   co,
		Token:         token,
		OperatorToken: opToken,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, auditPath, log
}

func TestAuditEndpointRequiresOperatorToken(t *testing.T) {
	srv, _, _ := auditServer(t, operatorToken)
	for name, c := range map[string]struct {
		auth string
		want int
	}{
		"missing token": {"", http.StatusUnauthorized},
		"wrong token":   {"nope", http.StatusUnauthorized},
		"app token":     {token, http.StatusForbidden},
		"operator":      {operatorToken, http.StatusOK},
	} {
		if code, out := call(t, srv, "GET", "/v1/audit", c.auth, nil); code != c.want {
			t.Errorf("%s: status %d, want %d (%v)", name, code, c.want, out)
		}
	}

	unconfigured, _, _ := auditServer(t, "")
	if code, out := call(t, unconfigured, "GET", "/v1/audit", token, nil); code != http.StatusForbidden {
		t.Fatalf("app token without operator token configured: status %d (%v)", code, out)
	}
	if code, out := call(t, unconfigured, "GET", "/v1/audit", "anything", nil); code != http.StatusForbidden {
		t.Fatalf("unconfigured operator token must stay disabled: status %d (%v)", code, out)
	}
}

func TestAuditEndpointPagesAndReportsChainVerification(t *testing.T) {
	srv, auditPath, log := auditServer(t, operatorToken)

	code, empty := call(t, srv, "GET", "/v1/audit", operatorToken, nil)
	if code != http.StatusOK || empty["verified"] != true || empty["has_more"] != false || len(empty["records"].([]any)) != 0 {
		t.Fatalf("empty log: status %d: %v", code, empty)
	}

	for _, outcome := range []string{"signed", "refused", "signed", "failed", "signed"} {
		if _, err := log.Append(audit.Record{
			Time:    time.Unix(1_700_000_000, 0).UTC(),
			Session: "s1",
			Kind:    "transaction",
			TxHash:  strings.Repeat("a", 64),
			Outcome: outcome,
		}); err != nil {
			t.Fatal(err)
		}
	}

	code, p1 := call(t, srv, "GET", "/v1/audit?limit=2", operatorToken, nil)
	recs1 := p1["records"].([]any)
	if code != http.StatusOK || p1["verified"] != true || p1["has_more"] != true || len(recs1) != 2 {
		t.Fatalf("page 1: status %d: %v", code, p1)
	}
	if recs1[0].(map[string]any)["seq"].(float64) != 1 || recs1[1].(map[string]any)["seq"].(float64) != 2 {
		t.Fatalf("unexpected page 1 seqs: %v", recs1)
	}

	code, p2 := call(t, srv, "GET", "/v1/audit?after=2&limit=2", operatorToken, nil)
	recs2 := p2["records"].([]any)
	if code != http.StatusOK || p2["verified"] != true || p2["has_more"] != true || len(recs2) != 2 {
		t.Fatalf("page 2: status %d: %v", code, p2)
	}
	if recs2[0].(map[string]any)["seq"].(float64) != 3 || recs2[1].(map[string]any)["seq"].(float64) != 4 {
		t.Fatalf("unexpected page 2 seqs: %v", recs2)
	}

	code, p3 := call(t, srv, "GET", "/v1/audit?after=4&limit=2", operatorToken, nil)
	recs3 := p3["records"].([]any)
	if code != http.StatusOK || p3["verified"] != true || p3["has_more"] != false || len(recs3) != 1 {
		t.Fatalf("page 3: status %d: %v", code, p3)
	}
	if recs3[0].(map[string]any)["seq"].(float64) != 5 {
		t.Fatalf("unexpected page 3 seqs: %v", recs3)
	}

	for _, bad := range []string{"after=-1", "after=abc", "limit=0", "limit=-5", "limit=1001", "limit=abc"} {
		if code, out := call(t, srv, "GET", "/v1/audit?"+bad, operatorToken, nil); code != http.StatusBadRequest {
			t.Errorf("bad query %s: status %d (%v)", bad, code, out)
		}
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditPath, []byte(strings.Replace(string(raw), `"refused"`, `"signed"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, broken := call(t, srv, "GET", "/v1/audit?after=3&limit=10", operatorToken, nil)
	if code != http.StatusOK || broken["verified"] != false || broken["verify_error"] == "" {
		t.Fatalf("tampered chain must report verified=false: status %d: %v", code, broken)
	}
}
