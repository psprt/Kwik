package ktp

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type ktpVectors struct {
	Version         string         `json:"version"`
	AlicePrivJWK    map[string]any `json:"alice_priv_jwk"`
	AlicePubJWK     map[string]any `json:"alice_pub_jwk"`
	BobPrivJWK      map[string]any `json:"bob_priv_jwk"`
	BobPubJWK       map[string]any `json:"bob_pub_jwk"`
	SharedSecretHex string         `json:"shared_secret_hex"`
	SAS             string         `json:"sas"`
	LegacyAESKeyHex string         `json:"legacy_aes_key_hex"`
	DirUnbound      struct {
		C2SKeyHex string `json:"c2s_key_hex"`
		S2CKeyHex string `json:"s2c_key_hex"`
	} `json:"dir_unbound"`
	DirBound struct {
		AuthBinding string `json:"auth_binding"`
		C2SKeyHex   string `json:"c2s_key_hex"`
		S2CKeyHex   string `json:"s2c_key_hex"`
	} `json:"dir_bound"`
	Frame struct {
		Type         byte   `json:"type"`
		Flags        byte   `json:"flags"`
		TxID         string `json:"tx_id"`
		ChunkIndex   uint32 `json:"chunk_index"`
		NonceSaltHex string `json:"nonce_salt_hex"`
		NonceCounter uint64 `json:"nonce_counter"`
		IVHex        string `json:"iv_hex"`
		HeaderAADHex string `json:"header_aad_hex"`
		PlainUTF8    string `json:"plain_utf8"`
		FrameHex     string `json:"frame_hex"`
	} `json:"frame"`
	Envelope struct {
		ToID        string `json:"to_id"`
		FromID      string `json:"from_id"`
		EnvelopeHex string `json:"envelope_hex"`
	} `json:"envelope"`
}

func importPrivJWKForTest(t *testing.T, jwk map[string]any) *ecdh.PrivateKey {
	t.Helper()
	dStr, _ := jwk["d"].(string)
	dBytes, err := base64.RawURLEncoding.DecodeString(dStr)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ecdh.P256().NewPrivateKey(dBytes)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestKTP1ConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/ktp_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v ktpVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	alicePriv := importPrivJWKForTest(t, v.AlicePrivJWK)
	bobPriv := importPrivJWKForTest(t, v.BobPrivJWK)

	// 1. Legacy session key + SAS from both sides
	keyA, sasA, err := DeriveSession(alicePriv, v.BobPubJWK)
	if err != nil {
		t.Fatal(err)
	}
	keyB, sasB, err := DeriveSession(bobPriv, v.AlicePubJWK)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(keyA) != v.LegacyAESKeyHex || hex.EncodeToString(keyB) != v.LegacyAESKeyHex {
		t.Fatalf("legacy key mismatch: A=%x B=%x want=%s", keyA, keyB, v.LegacyAESKeyHex)
	}
	if sasA != v.SAS || sasB != v.SAS {
		t.Fatalf("SAS mismatch: A=%s B=%s want=%s", sasA, sasB, v.SAS)
	}

	// 2. Directional keys (unbound)
	c2s, s2c, sasD, err := DeriveDirectionalSession(alicePriv, v.BobPubJWK, "")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c2s) != v.DirUnbound.C2SKeyHex || hex.EncodeToString(s2c) != v.DirUnbound.S2CKeyHex || sasD != v.SAS {
		t.Fatalf("unbound dir keys mismatch: c2s=%x s2c=%x sas=%s", c2s, s2c, sasD)
	}

	// 3. Directional keys with sha256(authBinding) salt binding
	c2sB, s2cB, sasBound, err := DeriveDirectionalSession(bobPriv, v.AlicePubJWK, v.DirBound.AuthBinding)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c2sB) != v.DirBound.C2SKeyHex || hex.EncodeToString(s2cB) != v.DirBound.S2CKeyHex || sasBound != v.SAS {
		t.Fatalf("bound dir keys mismatch: c2s=%x s2c=%x sas=%s", c2sB, s2cB, sasBound)
	}

	// 4. Deterministic salt||counter nonce + 28-byte header AAD encrypt/decrypt
	var cn CounterNonce
	salt, _ := hex.DecodeString(v.Frame.NonceSaltHex)
	copy(cn.salt[:], salt)
	cn.ctr.Store(v.Frame.NonceCounter - 1)
	encFrame, err := EncryptKTPFrame(c2sB, v.Frame.Type, v.Frame.Flags, v.Frame.TxID, v.Frame.ChunkIndex, &cn, []byte(v.Frame.PlainUTF8))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(encFrame) != v.Frame.FrameHex {
		t.Fatalf("frame hex mismatch:\ngot:  %x\nwant: %s", encFrame, v.Frame.FrameHex)
	}
	if hex.EncodeToString(encFrame[:HeaderLen]) != v.Frame.HeaderAADHex {
		t.Fatalf("AAD header mismatch: got=%x want=%s", encFrame[:HeaderLen], v.Frame.HeaderAADHex)
	}
	dec, err := DecryptKTPFrame(c2sB, encFrame)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Type != v.Frame.Type || dec.Flags != v.Frame.Flags || dec.TxID != v.Frame.TxID || dec.ChunkIndex != v.Frame.ChunkIndex || string(dec.Plain) != v.Frame.PlainUTF8 {
		t.Fatalf("decoded frame mismatch: %+v", dec)
	}

	// AAD tamper check
	tampered := append([]byte(nil), encFrame...)
	tampered[3] ^= 0x01
	if _, err := DecryptKTPFrame(c2sB, tampered); err == nil {
		t.Fatal("expected AAD tamper rejection")
	}

	// 5. 0x12 relay envelope wrap/unwrap
	env := WrapRelayEnvelope(v.Envelope.ToID, v.Envelope.FromID, encFrame)
	if hex.EncodeToString(env) != v.Envelope.EnvelopeHex {
		t.Fatalf("envelope hex mismatch:\ngot:  %x\nwant: %s", env, v.Envelope.EnvelopeHex)
	}
	toID, fromID, inner, ok := UnwrapRelayEnvelope(env)
	if !ok || toID != v.Envelope.ToID || fromID != v.Envelope.FromID || hex.EncodeToString(inner) != v.Frame.FrameHex {
		t.Fatalf("unwrap envelope mismatch: ok=%v to=%q from=%q", ok, toID, fromID)
	}
}
