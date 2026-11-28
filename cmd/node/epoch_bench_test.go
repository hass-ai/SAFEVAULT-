package main

// Durée d'un renouvellement complet (Prepare puis Commit sur tous les nœuds, en TLS
// local) selon le nombre de fichiers. Ces mesures servent à choisir RENEWAL_INTERVAL et
// le délai par étape du coordinateur (stepTimeout, 30 s) : voir docs/renouvellement.md.
//
//	go test ./cmd/node -run '^$' -bench Renewal -benchtime 3x

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"safevault/internal/shamir"
	"safevault/internal/storage"
)

func BenchmarkRenewal(b *testing.B) {
	for _, files := range []int{100, 1_000, 10_000, 100_000} {
		b.Run(fmt.Sprintf("n=5/files=%d", files), func(b *testing.B) {
			benchmarkRenewal(b, 5, files)
		})
	}
}

func benchmarkRenewal(b *testing.B, n, files int) {
	c := startCluster(b, n)
	c.depositMany(b, files, 1)
	participants := c.participants()

	var prepare, commit time.Duration
	epoch := uint64(1)
	for b.Loop() {
		epoch++
		start := time.Now()
		for x, err := range c.prepareAll(b, context.Background(), epoch, participants) {
			if err != nil {
				b.Fatalf("Prepare sur le nœud %d : %v", x+1, err)
			}
		}
		prepare += time.Since(start)

		start = time.Now()
		c.commitAll(b, epoch)
		commit += time.Since(start)
	}
	b.ReportMetric(float64(prepare.Milliseconds())/float64(b.N), "ms-prepare/op")
	b.ReportMetric(float64(commit.Milliseconds())/float64(b.N), "ms-commit/op")
	b.ReportMetric(float64((prepare+commit).Microseconds())/float64(b.N*files), "µs/fichier")
}

// depositMany dépose files secrets d'un coup à l'époque epoch, sans passer par les RPC,
// pour que la mise en place du banc reste rapide.
func (c *testCluster) depositMany(b *testing.B, files int, epoch uint64) {
	b.Helper()
	perNode := make([][]storage.FileShare, len(c.nodes))
	for f := range files {
		secret, _ := shamir.NewSecret(rand.Reader)
		shares, err := shamir.Split(secret, testT, len(c.nodes), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		fileID := fmt.Sprintf("bench-%06d", f)
		for i, s := range shares {
			perNode[i] = append(perNode[i], storage.FileShare{
				FileID: fileID,
				Share:  storage.Share{X: s.Index, Value: s.Value.Bytes(), Epoch: epoch},
			})
		}
	}
	for i, node := range c.nodes {
		if err := node.store.PutPendingShares(perNode[i]); err != nil {
			b.Fatal(err)
		}
		if err := node.store.CommitEpoch(epoch); err != nil {
			b.Fatal(err)
		}
	}
}
