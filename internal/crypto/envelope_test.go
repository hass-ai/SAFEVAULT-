package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func newKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestEnvelope(t *testing.T) {
	alicePub, alice := newKeyPair(t)
	bobPub, bob := newKeyPair(t)
	_, charlie := newKeyPair(t)
	secret := []byte("droits rw, expire le 01/12")

	env, err := Seal([]ed25519.PublicKey{bobPub, alicePub, bobPub}, secret)
	if err != nil {
		t.Fatal(err)
	}
	if env[1] != 2 {
		t.Fatalf("%d destinataires, attendu 2 (bob en double)", env[1])
	}
	for name, key := range map[string]ed25519.PrivateKey{"alice": alice, "bob": bob} {
		got, err := Open(key, env)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("%s ne lit pas l'enveloppe : %v", name, err)
		}
	}
	if _, err := Open(charlie, env); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("charlie lit une enveloppe qui ne lui est pas destinée : %v", err)
	}
	if bytes.Contains(env, secret) {
		t.Fatal("le contenu apparaît en clair dans l'enveloppe")
	}

	// Toute modification est détectée.
	for _, i := range []int{0, 3, len(env) - 1} {
		bad := append([]byte{}, env...)
		bad[i] ^= 1
		if _, err := Open(bob, bad); err == nil {
			t.Fatalf("enveloppe modifiée à l'octet %d acceptée", i)
		}
	}
	if _, err := Open(bob, env[:10]); !errors.Is(err, ErrEnvelope) {
		t.Fatal("enveloppe tronquée acceptée")
	}
	if _, err := Seal(nil, secret); !errors.Is(err, ErrEnvelope) {
		t.Fatal("enveloppe sans destinataire acceptée")
	}
}
