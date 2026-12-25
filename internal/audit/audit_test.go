package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestChainSurvivesReopenAndDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"signed", "refused"} {
		if _, err := l.Append(Record{Time: time.Unix(1, 0).UTC(), TxHash: "aa", Outcome: outcome}); err != nil {
			t.Fatal(err)
		}
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := l.Append(Record{Outcome: "signed"}); err != nil || r.Seq != 3 {
		t.Fatalf("append after reopen: seq %d, %v", r.Seq, err)
	}

	data, _ := os.ReadFile(path)
	cases := map[string]string{
		"edited":  strings.Replace(string(data), `"refused"`, `"signed"`, 1),
		"deleted": strings.Join(append(strings.SplitN(string(data), "\n", 3)[:1], strings.SplitN(string(data), "\n", 3)[2]), "\n"),
	}
	for name, tampered := range cases {
		p := filepath.Join(t.TempDir(), name+".jsonl")
		_ = os.WriteFile(p, []byte(tampered), 0o600)
		if _, err := Open(p); err == nil {
			t.Errorf("%s log was accepted", name)
		}
	}
}

func TestPageSlicesAndVerifiesFullChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if empty, err := l.Page(0, 10); err != nil || !empty.Verified || len(empty.Records) != 0 || empty.HasMore {
		t.Fatalf("empty log: %+v, %v", empty, err)
	}
	for range 5 {
		if _, err := l.Append(Record{Time: time.Unix(1, 0).UTC(), TxHash: "aa", Outcome: "signed"}); err != nil {
			t.Fatal(err)
		}
	}
	p1, err := l.Page(0, 2)
	if err != nil || !p1.Verified || !p1.HasMore || len(p1.Records) != 2 || p1.Records[0].Seq != 1 || p1.Records[1].Seq != 2 {
		t.Fatalf("first page: %+v, %v", p1, err)
	}
	p3, err := l.Page(4, 2)
	if err != nil || !p3.Verified || p3.HasMore || len(p3.Records) != 1 || p3.Records[0].Seq != 5 {
		t.Fatalf("final page: %+v, %v", p3, err)
	}
	raw, _ := os.ReadFile(path)
	_ = os.WriteFile(path, []byte(strings.Replace(string(raw), `"signed"`, `"refused"`, 1)), 0o600)
	broken, err := l.Page(2, 2)
	if err != nil || broken.Verified || broken.VerifyError == "" || len(broken.Records) != 2 {
		t.Fatalf("tampered earlier record must fail verification even on later page: %+v, %v", broken, err)
	}
}
