package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"safevault/internal/access"
	"safevault/internal/crypto"
	pb "safevault/proto"
)

// readyFileFor dépose et confirme un fichier pour l'utilisateur connecté dans ctx.
func readyFileFor(t *testing.T, c *testCoordinator, ctx context.Context) string {
	t.Helper()
	file, err := c.coord.CreateFile(ctx, &pb.CreateFileRequest{EncryptedName: []byte("nom chiffré"), Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.coord.ConfirmUpload(ctx, &pb.ConfirmUploadRequest{FileId: file.FileId, Manifest: manifestFor(1, 100)})
	if err != nil {
		t.Fatal(err)
	}
	return file.FileId
}

// person est un utilisateur de test inscrit et connecté.
type person struct {
	key ed25519.PrivateKey
	pub ed25519.PublicKey
	ctx context.Context
}

func newPerson(t *testing.T, c *testCoordinator, name string) person {
	t.Helper()
	key := registerUser(t, c, name)
	ctx, _ := loginToken(t, c, name, key)
	return person{key, key.Public().(ed25519.PublicKey), ctx}
}

// seal chiffre une autorisation comme le client : pour le destinataire, l'émetteur et owner.
func seal(t *testing.T, g *pb.Grant, owner ed25519.PublicKey) []byte {
	t.Helper()
	plain, err := proto.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Seal([]ed25519.PublicKey{g.GranteePublicKey, g.IssuerPublicKey, owner}, plain)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func share(t *testing.T, c *testCoordinator, from person, grantee string, g *pb.Grant, owner ed25519.PublicKey) error {
	t.Helper()
	_, err := c.coord.ShareFile(from.ctx, &pb.ShareFileRequest{FileId: g.FileId, Grantee: grantee,
		SealedGrant: seal(t, g, owner), EncryptedName: []byte("nom pour " + grantee)})
	return err
}

func revoke(c *testCoordinator, from person, fileID, grantee string, granteeKey ed25519.PublicKey, authority *pb.Grant) error {
	r := access.NewRevocation(from.key, fileID, granteeKey, time.Now(), authority)
	_, err := c.coord.RevokeShare(from.ctx, &pb.RevokeShareRequest{FileId: fileID, Grantee: grantee, Revocation: r})
	return err
}

func TestShareFileKeepsRightsEncrypted(t *testing.T) {
	c := startCoordinator(t)
	c.allNodesUp(t)
	alice, bob, charlie := newPerson(t, c, "alice"), newPerson(t, c, "bob"), newPerson(t, c, "charlie")
	fileID := readyFileFor(t, c, alice.ctx)

	_, err := c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID})
	wantCode(t, err, codes.NotFound, "GetFile de bob avant partage")

	now := time.Now()
	grant := access.NewGrant(alice.key, fileID, bob.pub, access.Read, now, now.Add(time.Hour), nil)
	if err := share(t, c, alice, "bob", grant, alice.pub); err != nil {
		t.Fatal(err)
	}

	// La base du coordinateur ne contient que l'autorisation chiffrée.
	stored, err := c.store.Grant(fileID, 2)
	plain, _ := proto.Marshal(grant)
	if err != nil || bytes.Contains(stored, plain) || bytes.Contains(stored, grant.Signature) {
		t.Fatalf("autorisation stockée en clair (%v)", err)
	}

	// Bob voit le fichier et déchiffre son autorisation ; charlie ne pourrait pas la lire.
	list, err := c.coord.ListFiles(bob.ctx, &pb.ListFilesRequest{})
	if err != nil || len(list.Files) != 1 || !list.Files[0].Shared || list.Files[0].Owner != "alice" {
		t.Fatalf("fichiers de bob : %+v, %v", list, err)
	}
	opened, err := crypto.Open(bob.key, list.Files[0].SealedGrant)
	got := &pb.Grant{}
	if err != nil || proto.Unmarshal(opened, got) != nil || got.Rights != access.Read {
		t.Fatalf("bob ne lit pas son autorisation : %v", err)
	}
	if _, err := crypto.Open(charlie.key, list.Files[0].SealedGrant); err == nil {
		t.Fatal("charlie lit l'autorisation de bob")
	}
	file, err := c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID})
	if err != nil || len(file.SealedGrant) == 0 {
		t.Fatalf("GetFile de bob : %+v, %v", file, err)
	}
	if own, _ := c.coord.GetFile(alice.ctx, &pb.GetFileRequest{FileId: fileID}); len(own.SealedGrant) != 0 {
		t.Fatal("autorisation renvoyée au propriétaire")
	}
	_, err = c.coord.GetFile(charlie.ctx, &pb.GetFileRequest{FileId: fileID})
	wantCode(t, err, codes.NotFound, "GetFile de charlie")

	// Pour agir, bob doit présenter son autorisation, et elle doit donner le droit voulu.
	_, err = c.coord.CreateVersion(bob.ctx, &pb.CreateVersionRequest{FileId: fileID, Size: 100})
	wantCode(t, err, codes.PermissionDenied, "CreateVersion sans autorisation")
	_, err = c.coord.CreateVersion(bob.ctx, &pb.CreateVersionRequest{FileId: fileID, Size: 100, Grant: grant})
	wantCode(t, err, codes.PermissionDenied, "CreateVersion avec un droit r")
	_, err = c.coord.RemoveFile(bob.ctx, &pb.RemoveFileRequest{FileId: fileID, Grant: grant})
	wantCode(t, err, codes.PermissionDenied, "RemoveFile avec un droit r")
	_, err = c.coord.ListAccess(bob.ctx, &pb.ListAccessRequest{FileId: fileID, Grant: grant})
	wantCode(t, err, codes.PermissionDenied, "ListAccess avec un droit r")
	// Une autorisation présentée par un autre que son destinataire est refusée.
	_, err = c.coord.RenameFile(charlie.ctx, &pb.RenameFileRequest{FileId: fileID, Grant: grant})
	wantCode(t, err, codes.PermissionDenied, "autorisation de bob présentée par charlie")

	// Alice retire l'accès : bob ne voit plus le fichier.
	if err := revoke(c, alice, fileID, "bob", bob.pub, nil); err != nil {
		t.Fatal(err)
	}
	_, err = c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID})
	wantCode(t, err, codes.NotFound, "GetFile de bob après retrait")
	if list, _ := c.coord.ListFiles(bob.ctx, &pb.ListFilesRequest{}); len(list.Files) != 0 {
		t.Fatalf("bob voit encore %d fichier(s)", len(list.Files))
	}
}

func TestShareFileRefused(t *testing.T) {
	c := startCoordinator(t)
	c.allNodesUp(t)
	alice, bob, charlie := newPerson(t, c, "alice"), newPerson(t, c, "bob"), newPerson(t, c, "charlie")
	fileID := readyFileFor(t, c, alice.ctx)
	now := time.Now()
	g := func(to ed25519.PublicKey) *pb.Grant {
		return access.NewGrant(alice.key, fileID, to, access.Read, now, time.Time{}, nil)
	}

	// Charlie n'a aucun accès : il ne peut rien partager.
	wantCode(t, share(t, c, charlie, "bob", g(bob.pub), alice.pub), codes.NotFound, "partage par un tiers")
	wantCode(t, share(t, c, alice, "inconnu", g(bob.pub), alice.pub), codes.NotFound, "destinataire inconnu")
	wantCode(t, share(t, c, alice, "alice", g(alice.pub), alice.pub), codes.InvalidArgument, "partage au propriétaire")
	_, err := c.coord.ShareFile(alice.ctx, &pb.ShareFileRequest{FileId: fileID, Grantee: "bob", EncryptedName: []byte("n")})
	wantCode(t, err, codes.InvalidArgument, "autorisation chiffrée manquante")

	// Bob, simple lecteur, ne peut pas retirer d'accès.
	bobGrant := g(bob.pub)
	if err := share(t, c, alice, "bob", bobGrant, alice.pub); err != nil {
		t.Fatal(err)
	}
	wantCode(t, revoke(c, bob, fileID, "bob", bob.pub, bobGrant), codes.PermissionDenied, "retrait sans le droit m")

	_, err = c.coord.GetUserKey(alice.ctx, &pb.GetUserKeyRequest{Username: "inconnu"})
	wantCode(t, err, codes.NotFound, "clé d'un inconnu")
}

func TestVersionsByWriter(t *testing.T) {
	c := startCoordinator(t)
	c.allNodesUp(t)
	alice, bob := newPerson(t, c, "alice"), newPerson(t, c, "bob")
	fileID := readyFileFor(t, c, alice.ctx)
	writer := access.NewGrant(alice.key, fileID, bob.pub, access.Read|access.Write, time.Now(), time.Time{}, nil)
	if err := share(t, c, alice, "bob", writer, alice.pub); err != nil {
		t.Fatal(err)
	}

	v, err := c.coord.CreateVersion(bob.ctx, &pb.CreateVersionRequest{FileId: fileID, Size: 200, Grant: writer})
	if err != nil || v.Version != 2 || len(v.Nodes) != 5 {
		t.Fatalf("CreateVersion : %+v, %v", v, err)
	}
	_, err = c.coord.ConfirmUpload(alice.ctx, &pb.ConfirmUploadRequest{FileId: fileID, Version: 2, Manifest: manifestFor(2, 200)})
	wantCode(t, err, codes.NotFound, "confirmation par un autre que l'auteur")
	_, err = c.coord.ConfirmUpload(bob.ctx, &pb.ConfirmUploadRequest{FileId: fileID, Version: 2, Manifest: manifestFor(2, 200)})
	if err != nil {
		t.Fatal(err)
	}

	cur, err := c.coord.GetFile(alice.ctx, &pb.GetFileRequest{FileId: fileID})
	if err != nil || cur.Version != 2 || cur.CurrentVersion != 2 || cur.Manifest.BlockCount != 2 {
		t.Fatalf("version actuelle : %+v, %v", cur, err)
	}
	old, err := c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID, Version: 1})
	if err != nil || old.Version != 1 || old.Manifest.BlockCount != 1 {
		t.Fatalf("version 1 : %+v, %v", old, err)
	}
	_, err = c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID, Version: 9})
	wantCode(t, err, codes.NotFound, "version inexistante")

	versions, err := c.coord.ListVersions(bob.ctx, &pb.ListVersionsRequest{FileId: fileID})
	if err != nil || len(versions.Versions) != 2 || versions.Versions[1].Author != "bob" || versions.Versions[0].Author != "alice" {
		t.Fatalf("ListVersions : %+v, %v", versions, err)
	}
}

func TestDelegationAndCoAdmin(t *testing.T) {
	c := startCoordinator(t)
	c.allNodesUp(t)
	alice, bob, carol, dave := newPerson(t, c, "alice"), newPerson(t, c, "bob"), newPerson(t, c, "carol"), newPerson(t, c, "dave")
	fileID := readyFileFor(t, c, alice.ctx)
	now := time.Now()

	bobGrant := access.NewGrant(alice.key, fileID, bob.pub, access.Read|access.Share, now, time.Time{}, nil)
	daveGrant := access.NewGrant(alice.key, fileID, dave.pub, access.Read|access.Manage, now, time.Time{}, nil)
	for _, s := range []struct {
		name string
		g    *pb.Grant
	}{{"bob", bobGrant}, {"dave", daveGrant}} {
		if err := share(t, c, alice, s.name, s.g, alice.pub); err != nil {
			t.Fatal(err)
		}
	}
	// bob repartage à carol : le coordinateur retient que l'accès vient de bob.
	carolGrant := access.NewGrant(bob.key, fileID, carol.pub, access.Read, now, time.Time{}, bobGrant)
	if err := share(t, c, bob, "carol", carolGrant, alice.pub); err != nil {
		t.Fatal(err)
	}

	entries, err := c.coord.ListAccess(dave.ctx, &pb.ListAccessRequest{FileId: fileID, Grant: daveGrant})
	if err != nil || len(entries.Entries) != 4 || !entries.Entries[0].Owner || entries.Entries[0].Username != "alice" {
		t.Fatalf("ListAccess : %+v, %v", entries, err)
	}
	for _, e := range entries.Entries {
		if e.Username == "carol" {
			if e.GrantedBy != "bob" {
				t.Fatalf("carol a reçu son accès de %q, attendu bob", e.GrantedBy)
			}
			// Dave n'est ni destinataire, ni émetteur, ni propriétaire : il ne lit pas les droits de carol.
			if _, err := crypto.Open(dave.key, e.SealedGrant); err == nil {
				t.Fatal("dave lit les droits de carol")
			}
			if _, err := crypto.Open(alice.key, e.SealedGrant); err != nil {
				t.Fatal("la propriétaire ne lit pas les droits de carol")
			}
		}
	}

	// dave (m) retire bob : l'accès de carol, qui en découle, tombe aussi.
	if err := revoke(c, dave, fileID, "bob", bob.pub, daveGrant); err != nil {
		t.Fatal(err)
	}
	for _, p := range []person{bob, carol} {
		if list, _ := c.coord.ListFiles(p.ctx, &pb.ListFilesRequest{}); len(list.Files) != 0 {
			t.Fatalf("le fichier reste visible après le retrait en cascade : %+v", list.Files)
		}
	}

	// dave renomme, mais ne peut pas supprimer (pas de droit d).
	_, err = c.coord.RenameFile(dave.ctx, &pb.RenameFileRequest{FileId: fileID, Grant: daveGrant, Names: []*pb.UserName{
		{Username: "alice", EncryptedName: []byte("nouveau pour alice")},
		{Username: "dave", EncryptedName: []byte("nouveau pour dave")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	list, _ := c.coord.ListFiles(alice.ctx, &pb.ListFilesRequest{})
	if string(list.Files[0].EncryptedName) != "nouveau pour alice" {
		t.Fatalf("nom non remplacé : %q", list.Files[0].EncryptedName)
	}
	_, err = c.coord.RemoveFile(dave.ctx, &pb.RemoveFileRequest{FileId: fileID, Grant: daveGrant})
	wantCode(t, err, codes.PermissionDenied, "suppression sans le droit d")
}

func TestRemoveAndTransfer(t *testing.T) {
	c := startCoordinator(t)
	c.allNodesUp(t)
	alice, bob, carol := newPerson(t, c, "alice"), newPerson(t, c, "bob"), newPerson(t, c, "carol")
	fileID := readyFileFor(t, c, alice.ctx)
	now := time.Now()

	tr := access.NewTransfer(alice.key, fileID, bob.pub, now)
	_, err := c.coord.TransferFile(carol.ctx, &pb.TransferFileRequest{NewOwner: "carol", Transfer: tr, EncryptedName: []byte("n")})
	wantCode(t, err, codes.NotFound, "transfert par un tiers")
	_, err = c.coord.TransferFile(alice.ctx, &pb.TransferFileRequest{NewOwner: "carol", Transfer: tr, EncryptedName: []byte("n")})
	wantCode(t, err, codes.InvalidArgument, "transfert annoncé pour un autre")

	// alice garde lecture et écriture, par une autorisation signée avant le transfert.
	keep := access.NewGrant(alice.key, fileID, alice.pub, access.Read|access.Write, now, time.Time{}, nil)
	_, err = c.coord.TransferFile(alice.ctx, &pb.TransferFileRequest{NewOwner: "bob", Transfer: tr, EncryptedName: []byte("nom pour bob")})
	if err != nil {
		t.Fatal(err)
	}
	if err := share(t, c, alice, "alice", keep, bob.pub); err != nil {
		t.Fatalf("accès conservé par l'ancienne propriétaire refusé : %v", err)
	}
	if _, err := c.coord.GetFile(alice.ctx, &pb.GetFileRequest{FileId: fileID}); err != nil {
		t.Fatalf("alice ne voit plus le fichier : %v", err)
	}
	if own, err := c.coord.GetFile(bob.ctx, &pb.GetFileRequest{FileId: fileID}); err != nil || len(own.SealedGrant) != 0 {
		t.Fatalf("bob doit être propriétaire : %+v, %v", own, err)
	}
	// alice (rw) ne peut ni supprimer ni gérer les accès.
	_, err = c.coord.RemoveFile(alice.ctx, &pb.RemoveFileRequest{FileId: fileID, Grant: keep})
	wantCode(t, err, codes.PermissionDenied, "suppression par l'ancienne propriétaire")

	if _, err := c.coord.RemoveFile(bob.ctx, &pb.RemoveFileRequest{FileId: fileID}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []person{alice, bob} {
		_, err := c.coord.GetFile(p.ctx, &pb.GetFileRequest{FileId: fileID})
		wantCode(t, err, codes.NotFound, "GetFile après suppression")
	}
}
