package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	pb "safevault/proto"
)

// Les groupes sont gardés chez le client, dans un fichier à côté de la clé : le
// coordinateur n'en sait rien. Partager avec « @groupe » signe une autorisation par
// membre ; les nœuds ne connaissent pas les groupes.

// groupsPath renvoie le fichier des groupes de l'utilisateur.
func (c Config) groupsPath(username string) string {
	return filepath.Join(filepath.Dir(c.keyPath(username)), username+".groups.json")
}

func loadGroups(cfg Config, username string) (map[string][]string, error) {
	groups := map[string][]string{}
	data, err := os.ReadFile(cfg.groupsPath(username))
	if errors.Is(err, os.ErrNotExist) {
		return groups, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, fmt.Errorf("fichier des groupes illisible (%s)", cfg.groupsPath(username))
	}
	return groups, nil
}

func saveGroups(cfg Config, username string, groups map[string][]string) error {
	data, err := json.MarshalIndent(groups, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cfg.groupsPath(username), data, 0o600)
}

// runGroup gère les groupes de l'utilisateur : create, delete, add, rm, ls.
func runGroup(cfg Config, args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	a, err := open(cfg, 30*time.Second)
	if err != nil {
		return err
	}
	defer a.close()

	groups, err := loadGroups(cfg, a.user)
	if err != nil {
		return err
	}
	sub, rest := args[0], args[1:]
	switch {
	case sub == "ls" && len(rest) == 0:
		if len(groups) == 0 {
			info("Aucun groupe. Créez-en un avec « client group create <nom> ».")
			return nil
		}
		names := make([]string, 0, len(groups))
		for name := range groups {
			names = append(names, name)
		}
		sort.Strings(names)
		t := newTable("GROUPE", "MEMBRES")
		for _, name := range names {
			members := strings.Join(groups[name], ", ")
			if members == "" {
				members = dim("(vide)")
			}
			t.row("@"+name, members)
		}
		t.flush()
		info("Groupes gardés sur ce poste (%s) : le serveur ne les connaît pas.", cfg.groupsPath(a.user))
		return nil

	case sub == "create" && len(rest) == 1:
		if !validName(rest[0]) {
			return fmt.Errorf("nom de groupe invalide : lettres, chiffres, « - », « _ » et « . »")
		}
		if _, ok := groups[rest[0]]; ok {
			return fmt.Errorf("le groupe @%s existe déjà", rest[0])
		}
		groups[rest[0]] = []string{}
		if err := saveGroups(cfg, a.user, groups); err != nil {
			return err
		}
		success("Groupe @%s créé.", rest[0])
		return nil

	case sub == "delete" && len(rest) == 1:
		if _, ok := groups[rest[0]]; !ok {
			return fmt.Errorf("groupe @%s introuvable", rest[0])
		}
		delete(groups, rest[0])
		if err := saveGroups(cfg, a.user, groups); err != nil {
			return err
		}
		success("Groupe @%s supprimé (les partages déjà faits restent en place).", rest[0])
		return nil

	case (sub == "add" || sub == "rm") && len(rest) >= 2:
		group := rest[0]
		members, ok := groups[group]
		if !ok {
			return fmt.Errorf("groupe @%s introuvable", group)
		}
		for _, user := range rest[1:] {
			if sub == "add" {
				// On vérifie que l'utilisateur existe avant de l'ajouter.
				if _, err := a.coord.GetUserKey(a.ctx, &pb.GetUserKeyRequest{Username: user}); err != nil {
					return fmt.Errorf("%s : %w", user, err)
				}
				if !slices.Contains(members, user) {
					members = append(members, user)
				}
			} else {
				i := slices.Index(members, user)
				if i < 0 {
					return fmt.Errorf("%s n'est pas dans @%s", user, group)
				}
				members = slices.Delete(members, i, i+1)
			}
		}
		sort.Strings(members)
		groups[group] = members
		if err := saveGroups(cfg, a.user, groups); err != nil {
			return err
		}
		if sub == "add" {
			success("Ajouté à @%s : %s", group, strings.Join(rest[1:], ", "))
			info("Les fichiers déjà partagés avec @%s ne leur sont pas ouverts : repartagez-les (client share <fichier> @%s).", group, group)
		} else {
			success("Retiré de @%s : %s", group, strings.Join(rest[1:], ", "))
			info("Leurs accès déjà donnés restent : retirez-les avec « client revoke <fichier> <utilisateur> ».")
		}
		return nil
	}
	return errUsage
}

// validName accepte les noms de groupe simples (comme les noms d'utilisateur).
func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
