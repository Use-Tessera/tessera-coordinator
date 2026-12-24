// Package testsigner provides fake Tessera signers for tests. They replay a
// real 2-of-3 FROST run recorded by tessera-signer's own test suite, so code
// under test handles genuine commitments, shares and signatures.
package testsigner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Use-Tessera/tessera-coordinator/internal/signer"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Transcript is testdata/transcript.json.
type Transcript struct {
	Network        string `json:"network"`
	Account        string `json:"account"`
	GroupPublicKey string `json:"group_public_key"`
	Threshold      int    `json:"threshold"`
	Envelope       string `json:"envelope"`
	Signers        []struct {
		Identifier   string `json:"identifier"`
		PolicySHA256 string `json:"policy_sha256"`
		Commitments  string `json:"commitments"`
		Share        string `json:"share"`
	} `json:"signers"`
	Aggregate signer.Aggregate `json:"aggregate"`
	Auth      struct {
		Entry        string `json:"entry"`
		LatestLedger uint32 `json:"latest_ledger"`
		Signers      []*struct {
			Commitments string `json:"commitments"`
			Share       string `json:"share"`
		} `json:"signers"`
		Aggregate signer.AuthAggregate `json:"aggregate"`
	} `json:"auth"`
}

// Load reads a transcript file.
func Load(t testing.TB, path string) Transcript {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var tr Transcript
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatal(err)
	}
	return tr
}

// Behaviour tweaks one fake signer.
type Behaviour struct {
	Offline       bool          // round 1 fails
	Online        bool          // participate even when transcript omitted this signer's round-1 nonce
	TimeoutRound2 bool          // round 2 hangs past the signer client's HTTP timeout
	Refuse        []string      // round 2 refuses with these violations
	BadSig        bool          // aggregate returns a forged signature
	Tamper        bool          // aggregate/auth returns a validly signed but altered entry
	Account       string        // /v1/info reports this account instead
	Round1Calls   *atomic.Int32 // optional counter incremented on each /v1/round1 call
	Round2Calls   *atomic.Int32 // optional counter incremented on each /v1/round2(/auth) call
}

// Signer starts a fake replaying signer i of the transcript's transaction run.
func Signer(t testing.TB, tr Transcript, i int, b Behaviour) *signer.Client {
	t.Helper()
	return start(t, tr, i, b, false)
}

func start(t testing.TB, tr Transcript, i int, b Behaviour, auth bool) *signer.Client {
	t.Helper()
	s := tr.Signers[i]
	commitments, share, authShare := s.Commitments, s.Share, ""
	if auth {
		commitments = ""
		if a := tr.Auth.Signers[i]; a != nil {
			commitments, authShare = a.Commitments, a.Share
		}
	}
	if b.Online && commitments == "" {
		sum := sha256.Sum256([]byte("tessera-testsigner:" + s.Identifier))
		commitments = "00" + hex.EncodeToString(sum[:]) + hex.EncodeToString(sum[:])
		share = hex.EncodeToString(sum[:])
		authShare = share
	}
	var mu sync.Mutex
	openSessions := map[string]string{}
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, _ *http.Request) {
		account := tr.Account
		if b.Account != "" {
			account = b.Account
		}
		reply(w, 200, signer.Info{Protocol: signer.Protocol, Identifier: s.Identifier, Account: account, Threshold: tr.Threshold, Signers: len(tr.Signers), Network: tr.Network, PolicySHA256: s.PolicySHA256})
	})
	consumeSession := func(session string, reqCommitments map[string]string) bool {
		mu.Lock()
		defer mu.Unlock()
		want, ok := openSessions[session]
		delete(openSessions, session)
		return ok && reqCommitments[s.Identifier] == want
	}
	mux.HandleFunc("POST /v1/round1", func(w http.ResponseWriter, r *http.Request) {
		if b.Round1Calls != nil {
			b.Round1Calls.Add(1)
		}
		if b.Offline || commitments == "" {
			reply(w, 503, map[string]string{"error": "offline"})
			return
		}
		var req struct {
			Session string `json:"session"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		_, dup := openSessions[req.Session]
		if req.Session == "" || dup {
			mu.Unlock()
			reply(w, 409, map[string]string{"error": "reused or empty session"})
			return
		}
		openSessions[req.Session] = commitments
		mu.Unlock()
		reply(w, 200, map[string]string{"identifier": s.Identifier, "commitments": commitments})
	})
	mux.HandleFunc("POST /v1/round2", func(w http.ResponseWriter, r *http.Request) {
		if b.Round2Calls != nil {
			b.Round2Calls.Add(1)
		}
		var req struct {
			Session     string            `json:"session"`
			Envelope    string            `json:"envelope"`
			Commitments map[string]string `json:"commitments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !consumeSession(req.Session, req.Commitments) {
			reply(w, 400, map[string]string{"error": "unknown or already-consumed session nonce"})
			return
		}
		if b.TimeoutRound2 {
			<-r.Context().Done()
			return
		}
		if len(b.Refuse) > 0 {
			reply(w, 403, map[string]any{"error": "policy refused the transaction", "violations": b.Refuse})
			return
		}
		if req.Envelope != tr.Envelope || len(req.Commitments) != tr.Threshold {
			reply(w, 400, map[string]string{"error": "unexpected request"})
			return
		}
		reply(w, 200, map[string]string{"identifier": s.Identifier, "share": share})
	})
	mux.HandleFunc("POST /v1/aggregate", func(w http.ResponseWriter, _ *http.Request) {
		agg := tr.Aggregate
		if b.BadSig {
			agg.Signature = strings.Repeat("ab", 64)
		}
		reply(w, 200, agg)
	})
	mux.HandleFunc("POST /v1/round2/auth", func(w http.ResponseWriter, r *http.Request) {
		if b.Round2Calls != nil {
			b.Round2Calls.Add(1)
		}
		var req struct {
			Session      string            `json:"session"`
			AuthEntry    string            `json:"auth_entry"`
			LatestLedger uint32            `json:"latest_ledger"`
			Commitments  map[string]string `json:"commitments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !consumeSession(req.Session, req.Commitments) {
			reply(w, 400, map[string]string{"error": "unknown or already-consumed session nonce"})
			return
		}
		if b.TimeoutRound2 {
			<-r.Context().Done()
			return
		}
		if len(b.Refuse) > 0 {
			reply(w, 403, map[string]any{"error": "policy refused the authorization", "violations": b.Refuse})
			return
		}
		if req.AuthEntry != tr.Auth.Entry || req.LatestLedger != tr.Auth.LatestLedger || len(req.Commitments) != tr.Threshold {
			reply(w, 400, map[string]string{"error": "unexpected request"})
			return
		}
		reply(w, 200, map[string]string{"identifier": s.Identifier, "share": authShare})
	})
	mux.HandleFunc("POST /v1/aggregate/auth", func(w http.ResponseWriter, _ *http.Request) {
		agg := tr.Auth.Aggregate
		if b.BadSig {
			agg.Signature = strings.Repeat("ab", 64)
		}
		if b.Tamper {
			agg.AuthEntry = tamper(t, agg.AuthEntry)
		}
		reply(w, 200, agg)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := signer.New(srv.URL, "")
	if b.TimeoutRound2 {
		c.HTTP.Timeout = 25 * time.Millisecond
	}
	return c
}

// Group starts one fake per transcript signer; behaviours apply by position.
// The transcript's second signer has no commitments, so it is offline by
// default and the first and third sign.
func Group(t testing.TB, tr Transcript, bs ...Behaviour) []*signer.Client {
	t.Helper()
	var out []*signer.Client
	for i := range tr.Signers {
		var b Behaviour
		if i < len(bs) {
			b = bs[i]
		}
		out = append(out, Signer(t, tr, i, b))
	}
	return out
}

// AuthGroup is Group for the transcript's authorization-entry run.
func AuthGroup(t testing.TB, tr Transcript, bs ...Behaviour) []*signer.Client {
	t.Helper()
	var out []*signer.Client
	for i := range tr.Signers {
		var b Behaviour
		if i < len(bs) {
			b = bs[i]
		}
		out = append(out, start(t, tr, i, b, true))
	}
	return out
}

// tamper bumps the entry's expiration, keeping the group's signature.
func tamper(t testing.TB, entry string) string {
	var e xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(entry, &e); err != nil {
		t.Error(err)
		return entry
	}
	e.Credentials.Address.SignatureExpirationLedger += 10_000
	out, err := xdr.MarshalBase64(e)
	if err != nil {
		t.Error(err)
	}
	return out
}
