package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/tun"
)

func TestEngineM4SRSTUNFakeIPAndKwikr(t *testing.T) {
	// 1. Start a local TCP echo target
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	_, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var echoPort uint16
	for _, ch := range echoPortStr {
		echoPort = echoPort*10 + uint16(ch-'0')
	}

	// 2. Write a real binary .srs rule-set file
	srsDir := t.TempDir()
	srsPath := filepath.Join(srsDir, "blocked.srs")
	rs := &ruleset.RuleSet{
		Rules: []ruleset.CompiledRule{
			{DomainMatcher: ruleset.NewSuccinctDomainMatcher(nil, []string{"blocked.m4.test"})},
		},
	}
	var srsBuf bytes.Buffer
	if err := ruleset.WriteSRS(&srsBuf, rs, ruleset.SRSVersion2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srsPath, srsBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Start KPP/1 server
	psk, err := kpp.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvEng, err := New(&config.Config{
		Mode: "server",
		Inbounds: []config.Inbound{
			{Tag: "kpp-in", Type: "kpp", Transport: "tls", Listen: "127.0.0.1:0", PSK: psk, AutoTLS: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvBound, err := srvEng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srvEng.Close()

	// 4. Start client Engine with: mixed + .srs rule-set + Fake-IP DNS + embedded Kwikr (KTP/1)
	cliCfg := &config.Config{
		Mode:      "client",
		APIListen: "127.0.0.1:0",
		DNS: &config.DNSConfig{
			FakeIPEnabled: true,
			FakeIPCIDR:    "198.18.0.0/15",
		},
		Kwikr: &config.KwikrConfig{
			Enabled:          true,
			Listen:           "127.0.0.1:0",
			Name:             "KwikM4Embedded",
			JoinLAN:          true,
			AllowLoopbackTCP: true,
		},
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"},
		},
		Outbounds: []config.Outbound{
			{Tag: "kpp-out", Type: "kpp", Transport: "tls", Server: srvBound["kpp-in"], PSK: psk, Insecure: true},
			{Tag: "direct", Type: "direct"},
			{Tag: "block", Type: "block"},
		},
		Route: config.Route{
			RuleSets: []config.RuleSetConfig{
				{Tag: "ads", Type: "local", Format: "binary", Path: srsPath},
			},
			Rules: []config.Rule{
				{RuleSet: []string{"ads"}, Outbound: "block"},
				{IPCIDR: []string{"127.0.0.0/8"}, Outbound: "kpp-out"},
			},
			Final: "direct",
		},
	}
	if err := cliCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cliEng, err := New(cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	cliBound, err := cliEng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer cliEng.Close()

	// Verify .srs rule-set blocks blocked.m4.test
	if _, err := cliEng.dialTCPTarget("sub.blocked.m4.test:443"); err == nil {
		t.Fatal("expected blocked.m4.test to be blocked by SRS rule-set")
	}

	// Verify embedded Kwikr (KTP/1) is running inside the same Engine
	resp, err := http.Get(cliBound["kwikr"] + "/api/health")
	if err != nil {
		t.Fatalf("kwikr health request failed: %v", err)
	}
	defer resp.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health["ok"] != true || health["protocol"] != "KTP/1" || health["nodeName"] != "KwikM4Embedded" {
		t.Fatalf("unexpected embedded kwikr health: %+v", health)
	}

	// 5. Attach TUN PipeDevice to client Engine and echo TCP through TUN -> KPP/1 -> echoLn
	cDev, sDev := tun.NewPipePair(1500)
	defer cDev.Close()
	if _, err := cliEng.StartTUNWithDevice(config.Inbound{Tag: "tun-in", Type: "tun", MTU: 1500, Sniff: true}, sDev); err != nil {
		t.Fatal(err)
	}

	clientIP := [4]byte{172, 19, 0, 2}
	loopIP := [4]byte{127, 0, 0, 1}
	var cSeq uint32 = 100
	_, _ = cDev.WritePacket(tun.BuildIPv4TCP(clientIP, loopIP, 45001, echoPort, cSeq, 0, tun.TCPSYN, 65535, 1400, nil))

	buf := make([]byte, 2048)
	readTCP := func() tun.TCPHeader {
		t.Helper()
		ch := make(chan tun.TCPHeader, 1)
		go func() {
			for {
				n, err := cDev.ReadPacket(buf)
				if err != nil {
					return
				}
				ip, _, err := tun.ParseIPv4(buf[:n])
				if err != nil || ip.Proto != tun.ProtoTCP {
					continue
				}
				th, err := tun.ParseTCP(ip.Payload)
				if err == nil && th.DstPort == 45001 {
					ch <- th
					return
				}
			}
		}()
		select {
		case th := <-ch:
			return th
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for TUN TCP segment")
			return tun.TCPHeader{}
		}
	}

	synAck := readTCP()
	if synAck.Flags&(tun.TCPSYN|tun.TCPACK) != (tun.TCPSYN | tun.TCPACK) {
		t.Fatalf("expected SYN+ACK, got %+v", synAck)
	}
	sSeq := synAck.Seq + 1
	cSeq++
	_, _ = cDev.WritePacket(tun.BuildIPv4TCP(clientIP, loopIP, 45001, echoPort, cSeq, sSeq, tun.TCPACK, 65535, 0, nil))

	msg := []byte("hello-tun-over-kpp1")
	_, _ = cDev.WritePacket(tun.BuildIPv4TCP(clientIP, loopIP, 45001, echoPort, cSeq, sSeq, tun.TCPPSH|tun.TCPACK, 65535, 0, msg))
	cSeq += uint32(len(msg))

	deadline := time.Now().Add(3 * time.Second)
	var got bytes.Buffer
	for got.Len() < len(msg) && time.Now().Before(deadline) {
		th := readTCP()
		if len(th.Payload) > 0 {
			got.Write(th.Payload)
			sSeq += uint32(len(th.Payload))
			_, _ = cDev.WritePacket(tun.BuildIPv4TCP(clientIP, loopIP, 45001, echoPort, cSeq, sSeq, tun.TCPACK, 65535, 0, nil))
		}
	}
	if !bytes.Equal(got.Bytes(), msg) {
		t.Fatalf("TUN->KPP/1 echo mismatch: got %q want %q", got.String(), string(msg))
	}

	// 6. Verify control API: /health, /match, and /probe through KPP/1 tunnel
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("203.0.113.42"))
	}))
	defer probeSrv.Close()

	apiBase := cliBound["api"]
	if apiBase == "" {
		t.Fatal("expected control API bound address")
	}
	hResp, err := http.Get(apiBase + "/health")
	if err != nil {
		t.Fatalf("api /health failed: %v", err)
	}
	defer hResp.Body.Close()
	var hData map[string]any
	if err := json.NewDecoder(hResp.Body).Decode(&hData); err != nil || hData["ok"] != true || hData["version"] != "0.6.1-alpha.2" {
		t.Fatalf("unexpected api /health: %+v err=%v", hData, err)
	}

	mResp, err := http.Get(apiBase + "/match?host=sub.blocked.m4.test&port=443&net=tcp")
	if err != nil {
		t.Fatalf("api /match failed: %v", err)
	}
	defer mResp.Body.Close()
	var mData map[string]any
	if err := json.NewDecoder(mResp.Body).Decode(&mData); err != nil || mData["outbound"] != "block" {
		t.Fatalf("unexpected api /match: %+v err=%v", mData, err)
	}

	pResp, err := http.Get(apiBase + "/probe?outbound=kpp-out&url=" + probeSrv.URL)
	if err != nil {
		t.Fatalf("api /probe failed: %v", err)
	}
	defer pResp.Body.Close()
	var pData ProbeResult
	if err := json.NewDecoder(pResp.Body).Decode(&pData); err != nil || !pData.OK || pData.Body != "203.0.113.42" {
		t.Fatalf("unexpected api /probe: %+v err=%v", pData, err)
	}
	_ = dns.TypeA
}
