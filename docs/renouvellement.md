# Période de renouvellement des parts

Décision D16 : comment choisir `RENEWAL_INTERVAL` (10 min par défaut) en fonction du
nombre de fichiers, de `n` et de `t`.

## Ce que coûte un renouvellement

Le coût ne dépend pas du nombre d'utilisateurs mais du nombre de secrets `F` : un par
fichier (et, avec le partage, un par version). Pour chaque secret, chaque nœud tire un
δ de degré `t-1` et envoie `δ(j)` aux `n-1` autres nœuds, en un seul `DeliverSubShares`
par destinataire.

| Poste                   | Ordre de grandeur                                    |
|-------------------------|------------------------------------------------------|
| Calcul par nœud         | `F·n·t` multiplications de scalaires                 |
| Réseau envoyé par nœud  | `F·(n-1)` sous-parts d'environ 70 octets             |
| Total échangé           | `F·n²` sous-parts                                     |
| Écritures par nœud      | `F` sous-parts et `F` parts en attente, puis Commit  |

Limites fixées par le code :

- `stepTimeout` du coordinateur (30 s) : Prepare doit finir avant, sinon l'époque est
  abandonnée ;
- `maxMessageSize` (32 Mio) : un `DeliverSubShares` tient jusqu'à environ 450 000
  fichiers ;
- pendant un renouvellement, les dépôts attendent.

## Mesures

`go test ./cmd/node -run '^$' -bench Renewal -benchtime 3x` (5 nœuds en TLS local,
`t = 3`, les 5 nœuds sur une même machine : Ryzen 5 5500U, WSL2). Durée `D` d'un
renouvellement complet, Prepare puis Commit.

| Fichiers | Avant (une transaction par part) | Après (`PutPendingShares`) | dont Prepare |
|---------:|---------------------------------:|---------------------------:|-------------:|
|      100 |                            2,7 s |                     0,35 s |       0,24 s |
|    1 000 |                     28 s (limite) |                     0,52 s |       0,36 s |
|   10 000 |                   8 min 13 s ✗   |                      2,6 s |        1,8 s |
|  100 000 |                                — |                       24 s |         17 s |

Avant le correctif, Prepare écrivait chaque nouvelle part dans sa propre transaction,
soit une synchronisation disque par fichier (environ 27 ms). Au-delà d'environ
1 000 fichiers, Prepare dépassait `stepTimeout` et aucune époque n'aboutissait.

Après le correctif, il reste environ 0,25 ms par fichier. Prepare atteint les 30 s vers
170 000 fichiers ; au-delà, il faut les leviers 2 ou 3 ci-dessous. Avec `T = 10 min` et
100 000 fichiers, le renouvellement occupe 4 % du temps : trop pour la règle ci-dessous. Sur de vraies machines,
chaque nœud a son propre disque et son propre processeur : ces chiffres sont un majorant.

## Règle de choix

**Plafond, fixé par la menace (G2).** L'attaquant mobile gagne s'il réunit `t` parts
d'une même époque ; un nœud compromis pendant un renouvellement voit l'ancienne et la
nouvelle part et compte pour deux époques. Le renouvellement ne chasse pas un attaquant
installé : il ne sert que si les nœuds compromis sont nettoyés (réinstallation, H3). La
fenêtre utile est donc `max(T, délai de détection et de réinstallation)` : renouveler
bien plus souvent que l'on ne réinstalle n'apporte presque rien.

**Plancher, fixé par le coût.** Avec `D` la durée d'un renouvellement :

- `D < stepTimeout`, sans quoi aucune époque n'aboutit ;
- `D ≤ 1 % de T`, pour que les dépôts restent disponibles : un dépôt refusé pendant un
  renouvellement n'est pas réessayé par le client, donc 99 % des dépôts doivent passer.
  Si le client réessaie un jour les dépôts refusés, `D ≤ 10 % de T` suffira.

Exemples : 10 000 fichiers (`D` = 2,6 s) donnent `T ≥ 4,3 min` ; 100 000 fichiers
(`D` = 24 s) donnent `T ≥ 40 min`. Proposition : `T = 1 h`.

On prend `T` proche du plafond. Si le plancher dépasse le plafond, on ne sacrifie pas
la sécurité : on change l'architecture (ci-dessous).

`n` et `t` se choisissent pour les garanties (`t` : confidentialité, G2 et G3 ;
`n - t` : pertes tolérées, G9), puis on vérifie le coût : le réseau croît en `n²`.

## Leviers si la charge augmente

1. Écritures groupées en une transaction (fait : `storage.PutPendingShares`, ×190 à 10 000 fichiers).
2. Délai par étape proportionnel à `F`, ou envoi des sous-parts par paquets.
3. Étalement : `K` groupes de fichiers, un groupe renouvelé toutes les `T/K`. Le coût
   total ne baisse pas, mais la charge est lissée et les dépôts ne sont gelés que pour
   un groupe.
4. Renouvellement sur événement (réinstallation d'un nœud, suspicion, révocation) en
   plus du renouvellement périodique, ce qui permet d'allonger `T`.
5. Hiérarchie de clés (un secret par utilisateur) : coût en nombre d'utilisateurs, mais
   incompatible avec le partage fichier par fichier (G7). Écarté.

À écarter : ne renouveler que les fichiers actifs. Un fichier non renouvelé laisse
l'attaquant accumuler des parts d'époques différentes, ce qui annule G2.
