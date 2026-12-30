package sub

import (
	"encoding/base64"
	"testing"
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

	trojan := "trojan://secretpass@hk.example.com:443?sni=hk.example.com#HK-01"
	n2, err := ParseURI(trojan)
	if err != nil || n2.Protocol != "trojan" || n2.Password != "secretpass" {
		t.Fatalf("unexpected trojan parse: %+v err=%v", n2, err)
	}

	ss := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:mypw")) + "@jp.example.com:8388#JP-SS"
	n3, err := ParseURI(ss)
	if err != nil || n3.Protocol != "ss" || n3.Method != "aes-256-gcm" || n3.Password != "mypw" || n3.Port != 8388 {
		t.Fatalf("unexpected ss parse: %+v err=%v", n3, err)
	}

	hy2 := "hy2://auth@sg.example.com:8443?sni=sg.example.com#SG-HY2"
	n4, err := ParseURI(hy2)
	if err != nil || n4.Protocol != "hysteria2" || n4.Password != "auth" {
		t.Fatalf("unexpected hy2 parse: %+v err=%v", n4, err)
	}

	rawSub := vless + "\n" + trojan + "\n" + ss + "\n" + hy2
	b64 := base64.StdEncoding.EncodeToString([]byte(rawSub))
	list, err := ParseSubscription(b64)
	if err != nil || len(list) != 4 {
		t.Fatalf("expected 4 nodes from base64 sub, got %d err=%v", len(list), err)
	}
}
