package mitm

import (
	"path/filepath"
	"testing"
)

func TestCassetteRecordAndReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "llm.cassette.json")
	c := NewCassette()
	if err := c.StartRecord(path); err != nil {
		t.Fatal(err)
	}
	reqBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
	c.Record("POST", "https://api.openai.com/v1/chat/completions", reqBody, 200,
		map[string]string{"Content-Type": "application/json", "Connection": "keep-alive"},
		[]byte(`{"choices":[{"message":{"content":"hello"}}]}`))
	st, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if st.Recorded != 1 || st.Entries != 1 {
		t.Fatalf("unexpected stop stats: %+v", st)
	}

	c2 := NewCassette()
	n, err := c2.StartReplay(path)
	if err != nil || n != 1 {
		t.Fatalf("replay start failed: n=%d err=%v", n, err)
	}
	ent, ok := c2.Lookup("POST", "https://api.openai.com/v1/chat/completions", reqBody)
	if !ok || ent.Status != 200 || ent.Body != `{"choices":[{"message":{"content":"hello"}}]}` {
		t.Fatalf("unexpected replay entry: ok=%v ent=%+v", ok, ent)
	}
	if _, ok := ent.Headers["Connection"]; ok {
		t.Fatalf("hop-by-hop header should be stripped: %+v", ent.Headers)
	}
	if _, ok := c2.Lookup("POST", "https://api.openai.com/v1/chat/completions", []byte(`other`)); ok {
		t.Fatal("expected miss for mismatched request body")
	}
	st2 := c2.Status()
	if st2.Replayed != 1 || st2.ReplayMiss != 1 {
		t.Fatalf("unexpected replay status: %+v", st2)
	}
}
