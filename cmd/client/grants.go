package main

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"safevault/internal/access"
	"safevault/internal/crypto"
	pb "safevault/proto"
)

// Les autorisations sont rangées chez le coordinateur sous forme chiffrée (enveloppe) :
// lisibles par le destinataire, celui qui a donné l'accès et le propriétaire, pas par le
// coordinateur. Le client les déchiffre pour connaître ses droits et pour les présenter
// aux nœuds, qui décident.

// entry est un fichier accessible, avec ce que le client a déchiffré.
type entry struct {
	*pb.FileInfo
	Name      string
	Grant     *pb.Grant // autorisation de l'utilisateur (nil pour le propriétaire)
	Rights    uint32
	ExpiresAt int64 // fin de l'accès (0 = sans limite)
}

// openGrant déchiffre une autorisation rangée par le coordinateur.
func (a *app) openGrant(sealed []byte) (*pb.Grant, error) {
	plain, err := crypto.Open(a.key, sealed)
	if err != nil {
		return nil, err
	}
	g := &pb.Grant{}
	if err := proto.Unmarshal(plain, g); err != nil {
		return nil, err
	}
	return g, nil
}

// sealGrant chiffre une autorisation pour son destinataire, son émetteur et les
// propriétaires du fichier (racine de la chaîne et propriétaire actuel).
func (a *app) sealGrant(g *pb.Grant, owners ...ed25519.PublicKey) ([]byte, error) {
	plain, err := proto.Marshal(g)
	if err != nil {
		return nil, err
	}
	recipients := []ed25519.PublicKey{g.GranteePublicKey, g.IssuerPublicKey, rootIssuer(g)}
	return crypto.Seal(append(recipients, owners...), plain)
}

// rootIssuer renvoie l'émetteur de la racine d'une chaîne : le propriétaire qui l'a signée.
func rootIssuer(g *pb.Grant) ed25519.PublicKey {
	for g.Parent != nil {
		g = g.Parent
	}
	return g.IssuerPublicKey
}

// newEntry déchiffre ce qui concerne l'utilisateur dans une ligne de ListFiles. Renvoie
// false pour un partage illisible ou expiré, que l'on n'affiche pas.
func (a *app) newEntry(f *pb.FileInfo) (*entry, bool) {
	e := &entry{FileInfo: f, Name: a.openName(f.EncryptedName)}
	if !f.Shared {
		e.Rights = access.All
		return e, true
	}
	g, err := a.openGrant(f.SealedGrant)
	if err != nil {
		return nil, false
	}
	e.Grant, e.Rights, e.ExpiresAt = g, g.Rights, access.Expiry(g)
	if e.ExpiresAt != 0 && time.Now().Unix() >= e.ExpiresAt {
		return nil, false
	}
	return e, true
}

// entries liste les fichiers accessibles, partages déchiffrés.
func (a *app) entries() ([]*entry, error) {
	resp, err := a.coord.ListFiles(a.ctx, &pb.ListFilesRequest{})
	if err != nil {
		return nil, err
	}
	var list []*entry
	for _, f := range resp.Files {
		if e, ok := a.newEntry(f); ok {
			list = append(list, e)
		}
	}
	return list, nil
}

// resolve trouve un fichier accessible à partir de son identifiant, du début de son
// identifiant (au moins 4 caractères) ou de son nom.
func (a *app) resolve(ref string) (*entry, error) {
	list, err := a.entries()
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if e.FileId == ref {
			return e, nil
		}
	}
	var matches []*entry
	for _, e := range list {
		if (len(ref) >= 4 && strings.HasPrefix(e.FileId, ref)) || e.Name == ref {
			matches = append(matches, e)
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("aucun fichier « %s » parmi vos fichiers (voir « client ls »)", ref)
	case 1:
		return matches[0], nil
	}
	var ids []string
	for _, e := range matches {
		ids = append(ids, e.FileId)
	}
	return nil, fmt.Errorf("« %s » désigne plusieurs fichiers, précisez l'identifiant : %s", ref, strings.Join(ids, ", "))
}

// accessEntry est une ligne de ListAccess, autorisation déchiffrée si possible.
type accessEntry struct {
	*pb.AccessEntry
	Grant    *pb.Grant // nil si illisible pour nous, ou pour le propriétaire
	Readable bool
}

// accessList renvoie qui a accès au fichier, en déchiffrant les autorisations que
// l'utilisateur peut lire (celles qu'il a données, ou toutes s'il est propriétaire).
func (a *app) accessList(e *entry) ([]*accessEntry, error) {
	resp, err := a.coord.ListAccess(a.ctx, &pb.ListAccessRequest{FileId: e.FileId, Grant: e.Grant})
	if err != nil {
		return nil, err
	}
	var list []*accessEntry
	for _, x := range resp.Entries {
		ae := &accessEntry{AccessEntry: x, Readable: x.Owner}
		if !x.Owner {
			if g, err := a.openGrant(x.SealedGrant); err == nil {
				ae.Grant, ae.Readable = g, true
			}
		}
		list = append(list, ae)
	}
	return list, nil
}
