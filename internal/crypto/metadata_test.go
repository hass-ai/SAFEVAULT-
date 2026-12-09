package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func newUserKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOwnName(t *testing.T) {
	alice := newUserKey(t)
	key, _ := NamesKey(alice)

	sealed, err := SealName(key, "dossier-médical.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("dossier")) {
		t.Fatal("le nom apparaît en clair")
	}
	name, err := OpenName(key, sealed)
	if err != nil || name != "dossier-médical.pdf" {
		t.Fatalf("nom %q, erreur %v", name, err)
	}

	// Deux chiffrements du même nom diffèrent (nonce aléatoire) : le coordinateur ne
	// peut pas repérer deux fichiers de même nom.
	again, _ := SealName(key, "dossier-médical.pdf")
	if bytes.Equal(sealed, again) {
		t.Fatal("deux chiffrements identiques")
	}

	bobKey, _ := NamesKey(newUserKey(t))
	if _, err := OpenName(bobKey, sealed); !errors.Is(err, ErrName) {
		t.Fatalf("un autre utilisateur lit le nom : %v", err)
	}
}

func TestSharedName(t *testing.T) {
	bob, charlie := newUserKey(t), newUserKey(t)

	sealed, err := SealNameFor(bob.Public().(ed25519.PublicKey), "rapport.txt")
	if err != nil {
		t.Fatal(err)
	}
	name, err := OpenNameFrom(bob, sealed)
	if err != nil || name != "rapport.txt" {
		t.Fatalf("nom %q, erreur %v", name, err)
	}
	if _, err := OpenNameFrom(charlie, sealed); !errors.Is(err, ErrName) {
		t.Fatalf("charlie lit un nom destiné à bob : %v", err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := OpenNameFrom(bob, sealed); !errors.Is(err, ErrName) {
		t.Fatalf("nom modifié accepté : %v", err)
	}
}

func TestPadding(t *testing.T) {
	for _, n := range []int{0, 1, 100, MinPaddedSize - 8, MinPaddedSize - 7, 1 << 20, 1_200_000, 3<<20 + 5} {
		data := make([]byte, n)
		rand.Read(data)
		padded := Pad(data)
		if len(padded) != PaddedSize(n) || len(padded) < n+8 || len(padded) < MinPaddedSize {
			t.Fatalf("n = %d : taille arrondie %d", n, len(padded))
		}
		got, err := Unpad(padded)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n = %d : aller-retour incorrect (%v)", n, err)
		}
	}

	// En dessous du minimum, toutes les tailles sont confondues.
	if PaddedSize(0) != MinPaddedSize || PaddedSize(MinPaddedSize-8) != MinPaddedSize {
		t.Fatal("les petits fichiers doivent tous faire 64 Kio")
	}
	// Exemple de la présentation : 1 200 000 octets deviennent 1 212 416 (37 × 32 Kio).
	if got := PaddedSize(1_200_000 - 8); got != 1_212_416 {
		t.Fatalf("PaddedSize(1,2 Mo) = %d, attendu 1 212 416", got)
	}

	bad := Pad([]byte("abc"))
	bad[0] = 0xff
	if _, err := Unpad(bad); !errors.Is(err, ErrPadding) {
		t.Fatalf("en-tête invalide accepté : %v", err)
	}
}

// TestPadmeOverhead vérifie les deux propriétés de Padmé sur toutes nos tailles : un
// surcoût d'au plus 1/32 (3,1 %), et peu de tailles visibles possibles (32 par doublement
// de taille), contre une seule pour la puissance de 2 et toutes sans remplissage.
func TestPadmeOverhead(t *testing.T) {
	sizes := map[int]bool{}
	for l := 1 << 20; l < 2<<20; l += 997 {
		p := PaddedSize(l - lengthHeader)
		if p < l || float64(p-l) > float64(l)/32 {
			t.Fatalf("L = %d : taille arrondie %d, surcoût trop grand", l, p)
		}
		sizes[p] = true
	}
	if len(sizes) > 33 {
		t.Fatalf("%d tailles visibles entre 1 et 2 Mio, attendu au plus 33", len(sizes))
	}
	for _, l := range []int{70_000, 5 << 20, 100 << 20, 1 << 30} {
		if p := PaddedSize(l); float64(p-l-lengthHeader) > float64(l)/32 {
			t.Fatalf("L = %d : surcoût %d", l, p-l)
		}
	}
}
