package sub

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseURIsAndSubscription(t *testing.T) {
	vless := "vless://11111111-2222-3333-4444-555555555555@node.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=01020304&type=tcp#US-Reality"
	n1, err := ParseURI(vless)
	if err != nil {
		t.Fatal(err)
	}
	if n1.Protocol != "vless" || n1.Security != "reality" || n1.ServerName != "www.apple.com" || n1.PublicKey != "PUBKEY" || n1.Name != "US-Reality" {
		t.Fatalf("unexpected vless parse: %+v", n1)
	}

	anyURI := "anytls://pw123@any.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY_B64&sid=aabbccdd#Any-REALITY"
	nAny, err := ParseURI(anyURI)
	if err != nil || nAny.Protocol != "anytls" || nAny.Password != "pw123" || nAny.Security != "reality" {
		t.Fatalf("unexpected anytls parse: %+v err=%v", nAny, err)
	}
	obAny, err := nAny.ToOutbound("any")
	if err != nil || obAny.Type != "anytls" || obAny.Transport != "reality" || obAny.Reality.PublicKey != "PUBKEY_B64" {
		t.Fatalf("unexpected anytls outbound: %+v err=%v", obAny, err)
	}

	tuicURI := "tuic://123e4567-e89b-12d3-a456-426614174000:tuicpw@tuic.example.com:443?sni=tuic.example.com&alpn=h3&udp_relay_mode=native&congestion_control=bbr#TUIC-v5"
	nTuic, err := ParseURI(tuicURI)
	if err != nil || nTuic.Protocol != "tuic" || nTuic.UUID != "123e4567-e89b-12d3-a456-426614174000" || nTuic.Password != "tuicpw" {
		t.Fatalf("unexpected tuic parse: %+v err=%v", nTuic, err)
	}
	obTuic, err := nTuic.ToOutbound("tuic")
	if err != nil || obTuic.Type != "tuic" || obTuic.Transport != "quic" || obTuic.UDPRelayMode != "native" {
		t.Fatalf("unexpected tuic outbound: %+v err=%v", obTuic, err)
	}

	ss := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==")) + "@jp.example.com:8388?security=tls&sni=jp.example.com&fp=chrome&type=ws&path=/ws#JP-SS2022"
	n3, err := ParseURI(ss)
	if err != nil || n3.Protocol != "ss" || n3.Method != "2022-blake3-aes-128-gcm" || n3.Port != 8388 {
		t.Fatalf("unexpected ss parse: %+v err=%v", n3, err)
	}
	obSS, err := n3.ToOutbound("ss")
	if err != nil || obSS.Type != "ss" || obSS.Transport != "ws+utls" || obSS.WSPath != "/ws" {
		t.Fatalf("unexpected ss outbound: %+v err=%v", obSS, err)
	}

	hy2 := "hy2://auth@sg.example.com:8443?sni=sg.example.com#SG-HY2"
	n4, err := ParseURI(hy2)
	if err != nil || n4.Protocol != "hysteria2" || n4.Password != "auth" {
		t.Fatalf("unexpected hy2 parse: %+v err=%v", n4, err)
	}
	obHy2, err := n4.ToOutbound("hy2")
	if err != nil || obHy2.Type != "hysteria2" || obHy2.Transport != "quic" {
		t.Fatalf("unexpected hy2 outbound: %+v err=%v", obHy2, err)
	}

	rawSub := vless + "\n" + anyURI + "\n" + tuicURI + "\n" + ss + "\n" + hy2
	b64 := base64.StdEncoding.EncodeToString([]byte(rawSub))
	list, err := ParseSubscription(b64)
	if err != nil || len(list) != 5 {
		t.Fatalf("expected 5 nodes from base64 sub, got %d err=%v", len(list), err)
	}
}

func TestFetchSubscriptionAndBuildConfig(t *testing.T) {
	lines := "anytls://pw@any.example.com:443?sni=www.microsoft.com&fp=chrome#HK-AnyTLS\n" +
		"tuic://123e4567-e89b-12d3-a456-426614174000:tpw@tuic.example.com:443?sni=tuic.example.com#SG-TUIC\n"
	blob := base64.StdEncoding.EncodeToString([]byte(lines))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(blob))
	}))
	defer srv.Close()

	nodes, err := FetchSubscription(context.Background(), srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	cfg, err := BuildClientConfigFromNodes(nodes, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Inbounds[0].Listen != "127.0.0.1:10810" || cfg.APIListen != "127.0.0.1:10811" || cfg.Route.Final != "auto" {
		t.Fatalf("unexpected built config: %+v", cfg)
	}
}
