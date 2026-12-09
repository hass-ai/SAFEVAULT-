package main

import (
	"bytes"
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"safevault/internal/access"
	"safevault/internal/metadata"
	pb "safevault/proto"
)

// maxSealedGrant borne la taille d'une autorisation chiffrée (chaîne de 4 maillons au plus).
const maxSealedGrant = 8 << 10

// errUserNotFound est renvoyée pour un destinataire inconnu.
var errUserNotFound = status.Error(codes.NotFound, "utilisateur inconnu")

// fileAccessInfo décrit ce que l'utilisateur connecté peut faire sur un fichier.
type fileAccessInfo struct {
	file   metadata.File
	user   metadata.User
	owner  bool
	rights uint32 // droits vérifiés de l'autorisation présentée (All pour le propriétaire)
}

// accessContext rassemble ce que le coordinateur sait d'un fichier pour vérifier une
// autorisation présentée : propriétaire actuel, anciens propriétaires et retraits.
func (s *coordinatorServer) accessContext(f metadata.File) (access.Context, error) {
	owner, err := s.store.UserByID(f.OwnerID)
	if err != nil {
		return access.Context{}, err
	}
	previous, err := s.store.PreviousOwners(f.ID)
	if err != nil {
		return access.Context{}, err
	}
	owners := []access.Owner{{Key: owner.PublicKey}}
	for _, p := range previous {
		owners = append(owners, access.Owner{Key: p.PublicKey, Until: p.Until})
	}
	return access.Context{
		FileID: f.ID,
		Owners: owners,
		RevokedAt: func(grantee []byte) (int64, bool, error) {
			return s.store.RevokedAt(f.ID, grantee)
		},
		Now: s.now(),
	}, nil
}

// fileAccess renvoie le fichier fileID si l'utilisateur connecté y a accès.
//
// Le coordinateur ne garde que des autorisations chiffrées, qu'il ne sait pas lire. Pour
// une action qui demande des droits (want ≠ 0 : nouvelle version, renommage, suppression,
// liste des accès), le client présente donc son autorisation en clair, comme aux nœuds :
// le coordinateur la vérifie (chaîne jusqu'au propriétaire, droits, expiration, retraits)
// sans la garder. Pour une simple lecture (want = 0), il suffit d'être propriétaire ou
// d'avoir un partage enregistré : ce sont les nœuds qui refuseront un accès expiré.
//
// Un fichier auquel l'utilisateur n'a aucun accès est « introuvable » : il ne peut pas
// savoir si un identifiant existe chez un autre.
func (s *coordinatorServer) fileAccess(ctx context.Context, fileID string, want uint32, presented *pb.Grant) (*fileAccessInfo, error) {
	userID, _ := userFromContext(ctx)
	setCallFile(ctx, fileID)
	f, err := s.store.File(fileID)
	if errors.Is(err, metadata.ErrNotFound) {
		return nil, errFileNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}
	user, err := s.store.UserByID(userID)
	if err != nil {
		return nil, internalError(err)
	}
	a := &fileAccessInfo{file: f, user: user}
	if f.OwnerID == userID {
		a.owner, a.rights = true, access.All
		return a, nil
	}
	shared, err := s.store.HasGrant(f.ID, userID)
	if err != nil {
		return nil, internalError(err)
	}
	if !shared && presented == nil {
		return nil, errFileNotFound
	}
	if want == 0 {
		return a, nil
	}
	if presented == nil {
		return nil, status.Errorf(codes.PermissionDenied, "présentez votre autorisation (il faut le droit %s)",
			access.RightsString(want))
	}
	c, err := s.accessContext(f)
	if err != nil {
		return nil, internalError(err)
	}
	a.rights, err = access.VerifyGrantFor(presented, user.PublicKey, want, c)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "autorisation refusée : %v", err)
	}
	return a, nil
}

// GetUserKey renvoie la clé publique d'un utilisateur, pour lui partager un fichier.
// Le client en affiche l'empreinte : le propriétaire peut la comparer avec le
// destinataire et détecter une clé substituée par un coordinateur malveillant.
func (s *coordinatorServer) GetUserKey(ctx context.Context, req *pb.GetUserKeyRequest) (*pb.GetUserKeyResponse, error) {
	if !usernamePattern.MatchString(req.Username) {
		return nil, status.Error(codes.InvalidArgument, "nom d'utilisateur invalide")
	}
	u, err := s.store.UserByName(req.Username)
	if errors.Is(err, metadata.ErrNotFound) {
		return nil, errUserNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}
	return &pb.GetUserKeyResponse{PublicKey: u.PublicKey}, nil
}

// ShareFile enregistre un partage. L'autorisation arrive chiffrée pour le destinataire,
// l'émetteur et le propriétaire : le coordinateur la range et la remet, sans connaître
// les droits ni l'expiration. Il vérifie seulement que l'émetteur a lui-même accès au
// fichier (propriétaire, partage enregistré, ou ancien propriétaire qui garde un accès au
// moment d'un transfert). Ce sont les nœuds qui acceptent ou refusent l'autorisation.
func (s *coordinatorServer) ShareFile(ctx context.Context, req *pb.ShareFileRequest) (*pb.ShareFileResponse, error) {
	userID, _ := userFromContext(ctx)
	if len(req.SealedGrant) == 0 || len(req.SealedGrant) > maxSealedGrant ||
		len(req.EncryptedName) == 0 || len(req.EncryptedName) > maxNameSize {
		return nil, status.Error(codes.InvalidArgument, "autorisation chiffrée ou nom manquant")
	}
	setCallFile(ctx, req.FileId)

	f, err := s.store.File(req.FileId)
	if errors.Is(err, metadata.ErrNotFound) {
		return nil, errFileNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}
	issuer, err := s.store.UserByID(userID)
	if err != nil {
		return nil, internalError(err)
	}
	allowed := f.OwnerID == userID
	if !allowed {
		if allowed, err = s.store.HasGrant(f.ID, userID); err != nil {
			return nil, internalError(err)
		}
	}
	if !allowed {
		previous, err := s.store.PreviousOwners(f.ID)
		if err != nil {
			return nil, internalError(err)
		}
		for _, p := range previous {
			allowed = allowed || bytes.Equal(p.PublicKey, issuer.PublicKey)
		}
	}
	if !allowed {
		return nil, errFileNotFound
	}
	grantee, err := s.store.UserByName(req.Grantee)
	if errors.Is(err, metadata.ErrNotFound) {
		return nil, errUserNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}

	err = s.store.PutGrant(f.ID, grantee.ID, userID, req.SealedGrant, req.EncryptedName)
	switch {
	case errors.Is(err, metadata.ErrNotFound):
		return nil, errFileNotFound
	case errors.Is(err, metadata.ErrConflict):
		return nil, status.Error(codes.FailedPrecondition, "dépôt pas encore confirmé")
	case errors.Is(err, metadata.ErrInvalidArgument):
		return nil, status.Error(codes.InvalidArgument, "le destinataire est le propriétaire du fichier")
	case err != nil:
		return nil, internalError(err)
	}
	return &pb.ShareFileResponse{}, nil
}

// RevokeShare enregistre un retrait d'accès signé (propriétaire ou droit m) et retire le
// partage, puis ceux que la personne avait donnés, qui découlaient du sien. Le client
// envoie la même révocation aux nœuds.
func (s *coordinatorServer) RevokeShare(ctx context.Context, req *pb.RevokeShareRequest) (*pb.RevokeShareResponse, error) {
	r := req.Revocation
	if r == nil || r.FileId != req.FileId {
		return nil, status.Error(codes.InvalidArgument, "révocation manquante")
	}
	a, err := s.fileAccess(ctx, req.FileId, access.Manage, r.Authority)
	if err != nil {
		return nil, err
	}
	grantee, err := s.store.UserByName(req.Grantee)
	if errors.Is(err, metadata.ErrNotFound) {
		return nil, errUserNotFound
	}
	if err != nil {
		return nil, internalError(err)
	}
	if !bytes.Equal(r.IssuerPublicKey, a.user.PublicKey) || !bytes.Equal(r.GranteePublicKey, grantee.PublicKey) {
		return nil, status.Error(codes.InvalidArgument, "révocation faite pour d'autres clés")
	}
	c, err := s.accessContext(a.file)
	if err != nil {
		return nil, internalError(err)
	}
	if err := access.VerifyRevocation(r, c); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "révocation refusée : %v", err)
	}
	if err := s.store.PutRevocation(a.file.ID, r.GranteePublicKey, r.RevokedAt); err != nil {
		return nil, internalError(err)
	}
	if _, err := s.store.DeleteGrantCascade(a.file.ID, grantee.ID); err != nil {
		return nil, internalError(err)
	}
	return &pb.RevokeShareResponse{}, nil
}

// ListAccess liste qui a accès au fichier (propriétaire, ou droit s ou m). Les droits et
// les expirations sont dans les autorisations chiffrées, que le client déchiffre.
func (s *coordinatorServer) ListAccess(ctx context.Context, req *pb.ListAccessRequest) (*pb.ListAccessResponse, error) {
	want := uint32(0)
	userID, _ := userFromContext(ctx)
	if f, err := s.store.File(req.FileId); err == nil && f.OwnerID != userID {
		want = access.Read
	}
	a, err := s.fileAccess(ctx, req.FileId, want, req.Grant)
	if err != nil {
		return nil, err
	}
	if !a.owner && a.rights&(access.Share|access.Manage) == 0 {
		return nil, status.Error(codes.PermissionDenied, "il faut le droit de partager (s) ou de gérer (m) pour voir les accès")
	}
	owner, err := s.store.UserByID(a.file.OwnerID)
	if err != nil {
		return nil, internalError(err)
	}
	resp := &pb.ListAccessResponse{Entries: []*pb.AccessEntry{{
		Username: owner.Username, PublicKey: owner.PublicKey, Owner: true,
	}}}
	grants, err := s.store.GrantsOf(a.file.ID)
	if err != nil {
		return nil, internalError(err)
	}
	for _, g := range grants {
		resp.Entries = append(resp.Entries, &pb.AccessEntry{
			Username: g.Grantee.Username, PublicKey: g.Grantee.PublicKey, GrantedBy: g.Issuer,
			GrantedAt: g.CreatedAt.Unix(), SealedGrant: g.SealedGrant,
		})
	}
	return resp, nil
}
