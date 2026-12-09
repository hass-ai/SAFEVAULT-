package crypto

// Enveloppe : une donnée chiffrée une seule fois, lisible par plusieurs destinataires.
//
// Sert à ranger chez le coordinateur des métadonnées qu'il ne doit pas lire, comme une
// autorisation de partage (droits, expiration, chaîne de délégation) : il la garde et la
// remet, mais seuls ses destinataires (le bénéficiaire, celui qui l'a donnée, le
// propriétaire du fichier) peuvent l'ouvrir.
//
// Format :
//
//	version (1) || nombre de destinataires (1)
//	|| pour chacun : longueur (2) || clé de contenu chiffrée pour lui (voir sealFor)
//	|| nonce (12) || contenu chiffré par AES-256-GCM avec la clé de contenu
//
// La clé de contenu est tirée au hasard pour chaque enveloppe.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	envelopeVersion = 1
	envelopeLabel   = "safevault/v1/envelope-key"
	envelopeKeyAAD  = "safevault/v1/envelope-key"
	envelopeBodyAAD = "safevault/v1/envelope-body"
	maxRecipients   = 16
)

// ErrEnvelope est renvoyée pour une enveloppe mal formée ou qui ne nous est pas destinée.
var ErrEnvelope = errors.New("crypto : enveloppe invalide ou non destinée à cette clé")

// Seal chiffre data pour les détenteurs des clés publiques Ed25519 recipients. Une clé
// répétée n'est comptée qu'une fois.
func Seal(recipients []ed25519.PublicKey, data []byte) ([]byte, error) {
	var unique []ed25519.PublicKey
	seen := map[string]bool{}
	for _, r := range recipients {
		if len(r) == ed25519.PublicKeySize && !seen[string(r)] {
			seen[string(r)] = true
			unique = append(unique, r)
		}
	}
	if len(unique) == 0 || len(unique) > maxRecipients {
		return nil, ErrEnvelope
	}

	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	defer clear(key)

	out := []byte{envelopeVersion, byte(len(unique))}
	for _, r := range unique {
		wrapped, err := sealFor(r, key)
		if err != nil {
			return nil, err
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(wrapped)))
		out = append(out, wrapped...)
	}
	body, err := sealWith(key, data, envelopeBodyAAD)
	if err != nil {
		return nil, err
	}
	return append(out, body...), nil
}

// Open déchiffre une enveloppe avec la clé privée Ed25519 d'un de ses destinataires.
func Open(private ed25519.PrivateKey, envelope []byte) ([]byte, error) {
	if len(envelope) < 2 || envelope[0] != envelopeVersion {
		return nil, ErrEnvelope
	}
	count, rest := int(envelope[1]), envelope[2:]
	var key []byte
	for i := 0; i < count; i++ {
		if len(rest) < 2 {
			return nil, ErrEnvelope
		}
		n := int(binary.BigEndian.Uint16(rest))
		if len(rest) < 2+n {
			return nil, ErrEnvelope
		}
		if key == nil {
			if k, err := openFrom(private, rest[2:2+n]); err == nil {
				key = k
			}
		}
		rest = rest[2+n:]
	}
	if key == nil {
		return nil, ErrEnvelope
	}
	defer clear(key)
	return openWith(key, rest, envelopeBodyAAD)
}

// sealFor chiffre data pour une clé publique Ed25519 : X25519 éphémère, échange de clé
// avec la clé X25519 équivalente du destinataire, clé AES dérivée par HKDF.
// Format : clé éphémère (32) || nonce (12) || chiffré.
func sealFor(recipient ed25519.PublicKey, data []byte) ([]byte, error) {
	recipientX, err := x25519Public(recipient)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(recipientX)
	if err != nil {
		return nil, err
	}
	salt := append(ephemeral.PublicKey().Bytes(), recipientX.Bytes()...)
	key, err := hkdf.Key(sha256.New, shared, salt, envelopeLabel, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	sealed, err := sealWith(key, data, envelopeKeyAAD)
	if err != nil {
		return nil, err
	}
	return append(ephemeral.PublicKey().Bytes(), sealed...), nil
}

func openFrom(private ed25519.PrivateKey, sealed []byte) ([]byte, error) {
	if len(sealed) < 32 {
		return nil, ErrEnvelope
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(sealed[:32])
	if err != nil {
		return nil, ErrEnvelope
	}
	own, err := x25519Private(private)
	if err != nil {
		return nil, err
	}
	shared, err := own.ECDH(ephemeral)
	if err != nil {
		return nil, ErrEnvelope
	}
	salt := append(append([]byte{}, sealed[:32]...), own.PublicKey().Bytes()...)
	key, err := hkdf.Key(sha256.New, shared, salt, envelopeLabel, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return openWith(key, sealed[32:], envelopeKeyAAD)
}

// sealWith chiffre data avec key (AES-256-GCM, nonce aléatoire) : nonce || chiffré.
func sealWith(key, data []byte, aad string) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, data, []byte(aad)), nil
}

func openWith(key, sealed []byte, aad string) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, ErrEnvelope
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(aad))
	if err != nil {
		return nil, ErrEnvelope
	}
	return plain, nil
}
