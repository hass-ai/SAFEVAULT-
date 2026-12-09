package metadata

import (
	"database/sql"
	"errors"
	"time"
)

// UserByID renvoie l'utilisateur d'identifiant id.
func (s *Store) UserByID(id int64) (User, error) {
	u := User{}
	err := s.db.QueryRow(`SELECT id, username, public_key FROM users WHERE id = ?`, id).
		Scan(&u.ID, &u.Username, &u.PublicKey)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// UserByKey renvoie l'utilisateur de clé publique publicKey.
func (s *Store) UserByKey(publicKey []byte) (User, error) {
	u := User{}
	err := s.db.QueryRow(`SELECT id, username, public_key FROM users WHERE public_key = ?`, publicKey).
		Scan(&u.ID, &u.Username, &u.PublicKey)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// PutGrant enregistre (ou remplace) le partage du fichier avec granteeID, donné par
// issuerID. sealedGrant est l'autorisation chiffrée, que le coordinateur ne sait pas lire ;
// encryptedName est le nom du fichier chiffré pour le destinataire. Le fichier doit être
// prêt, et le destinataire ne peut pas en être le propriétaire.
func (s *Store) PutGrant(fileID string, granteeID, issuerID int64, sealedGrant, encryptedName []byte) error {
	if len(sealedGrant) == 0 || len(encryptedName) == 0 {
		return ErrInvalidArgument
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var owner int64
	var status string
	err = tx.QueryRow(`SELECT owner_id, status FROM files WHERE file_id = ?`, fileID).Scan(&owner, &status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case owner == granteeID:
		return ErrInvalidArgument
	case status != FileReady:
		return ErrConflict
	}

	_, err = tx.Exec(`INSERT INTO grants (file_id, grantee_id, issuer_id, sealed_grant, encrypted_name, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (file_id, grantee_id) DO UPDATE
		SET issuer_id = excluded.issuer_id, sealed_grant = excluded.sealed_grant,
		    encrypted_name = excluded.encrypted_name, created_at = excluded.created_at`,
		fileID, granteeID, issuerID, sealedGrant, encryptedName, s.now().Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// HasGrant indique si un partage du fichier avec granteeID est enregistré.
func (s *Store) HasGrant(fileID string, granteeID int64) (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM grants WHERE file_id = ? AND grantee_id = ?)`,
		fileID, granteeID).Scan(&exists)
	return exists, err
}

// DeleteGrantCascade retire le partage du fichier avec granteeID, puis tous les partages
// que cette personne avait donnés, et ainsi de suite : leurs autorisations découlaient de
// la sienne. Renvoie le nombre de partages retirés.
func (s *Store) DeleteGrantCascade(fileID string, granteeID int64) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var removed int64
	queue := []int64{granteeID}
	seen := map[int64]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		res, err := tx.Exec(`DELETE FROM grants WHERE file_id = ? AND grantee_id = ?`, fileID, id)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		removed += n
		rows, err := tx.Query(`SELECT grantee_id FROM grants WHERE file_id = ? AND issuer_id = ?`, fileID, id)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var next int64
			if err := rows.Scan(&next); err != nil {
				rows.Close()
				return 0, err
			}
			queue = append(queue, next)
		}
		rows.Close()
	}
	return removed, tx.Commit()
}

// SetGrantName remplace le nom chiffré du fichier pour le destinataire granteeID.
func (s *Store) SetGrantName(fileID string, granteeID int64, name []byte) error {
	if len(name) == 0 {
		return ErrInvalidArgument
	}
	return expectOne(s.db.Exec(`UPDATE grants SET encrypted_name = ? WHERE file_id = ? AND grantee_id = ?`,
		name, fileID, granteeID))
}

// Grant renvoie l'autorisation chiffrée de granteeID sur le fichier.
func (s *Store) Grant(fileID string, granteeID int64) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRow(`SELECT sealed_grant FROM grants WHERE file_id = ? AND grantee_id = ?`,
		fileID, granteeID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sealed, err
}

// GrantRow est un partage d'un fichier.
type GrantRow struct {
	Grantee     User
	Issuer      string // nom de celui qui a donné l'accès
	SealedGrant []byte // autorisation chiffrée
	CreatedAt   time.Time
}

// GrantsOf renvoie les partages du fichier, par nom de destinataire.
func (s *Store) GrantsOf(fileID string) ([]GrantRow, error) {
	rows, err := s.db.Query(`SELECT u.id, u.username, u.public_key, coalesce(i.username, ''), g.sealed_grant,
		g.created_at
		FROM grants g JOIN users u ON u.id = g.grantee_id LEFT JOIN users i ON i.id = g.issuer_id
		WHERE g.file_id = ? ORDER BY u.username`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []GrantRow
	for rows.Next() {
		var g GrantRow
		var createdAt int64
		if err := rows.Scan(&g.Grantee.ID, &g.Grantee.Username, &g.Grantee.PublicKey, &g.Issuer, &g.SealedGrant,
			&createdAt); err != nil {
			return nil, err
		}
		g.CreatedAt = time.Unix(createdAt, 0)
		grants = append(grants, g)
	}
	return grants, rows.Err()
}

// SharedFile est un fichier partagé avec un utilisateur.
type SharedFile struct {
	File
	Owner         string // nom du propriétaire
	EncryptedName []byte // nom chiffré pour le destinataire
	SealedGrant   []byte // autorisation chiffrée du destinataire
}

// FilesSharedWith renvoie les fichiers prêts partagés avec granteeID.
func (s *Store) FilesSharedWith(granteeID int64) ([]SharedFile, error) {
	rows, err := s.db.Query(`SELECT f.file_id, f.owner_id, f.name, f.size, f.t, f.n, f.epoch, f.status,
		f.created_at, f.current_version, u.username, g.encrypted_name, g.sealed_grant
		FROM grants g JOIN files f ON f.file_id = g.file_id JOIN users u ON u.id = f.owner_id
		WHERE g.grantee_id = ? AND f.status = ? ORDER BY f.created_at, f.file_id`, granteeID, FileReady)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var files []SharedFile
	for rows.Next() {
		var sf SharedFile
		var createdAt int64
		err := rows.Scan(&sf.ID, &sf.OwnerID, &sf.Name, &sf.Size, &sf.T, &sf.N, &sf.Epoch, &sf.Status,
			&createdAt, &sf.CurrentVersion, &sf.Owner, &sf.EncryptedName, &sf.SealedGrant)
		if err != nil {
			return nil, err
		}
		sf.CreatedAt = time.Unix(createdAt, 0)
		files = append(files, sf)
	}
	return files, rows.Err()
}

// PutRevocation enregistre le retrait de l'accès de la clé granteeKey au fichier, à la
// date revokedAt. Seule la date la plus récente est gardée.
func (s *Store) PutRevocation(fileID string, granteeKey []byte, revokedAt int64) error {
	_, err := s.db.Exec(`INSERT INTO revocations (file_id, public_key, revoked_at) VALUES (?, ?, ?)
		ON CONFLICT (file_id, public_key) DO UPDATE SET revoked_at = max(revoked_at, excluded.revoked_at)`,
		fileID, granteeKey, revokedAt)
	return err
}

// RevokedAt renvoie la date du dernier retrait d'accès de granteeKey au fichier, s'il existe.
func (s *Store) RevokedAt(fileID string, granteeKey []byte) (int64, bool, error) {
	var at int64
	err := s.db.QueryRow(`SELECT revoked_at FROM revocations WHERE file_id = ? AND public_key = ?`,
		fileID, granteeKey).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return at, err == nil, err
}
