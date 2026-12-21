package session

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
)

func TestMultiSMFAssociationEndIsScopedToItsOwnSessions(t *testing.T) {
	c := New(testConfig(), &discardApplier{}, quietLogger())

	respA, ok := c.EstablishFrom("smf-a", establishment(0x7111, "10.45.0.2")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respA) != ie.CauseRequestAccepted {
		t.Fatalf("smf-a establishment was not accepted")
	}
	localA := upFSEID(t, respA)
	respB, ok := c.EstablishFrom("smf-b", establishment(0x7222, "10.45.0.3")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respB) != ie.CauseRequestAccepted {
		t.Fatalf("smf-b establishment was not accepted")
	}
	localB := upFSEID(t, respB)
	// The same CP F-SEID under two SMFs is two sessions: the key includes the
	// association, not just the SEID.
	respA2, ok := c.EstablishFrom("smf-a", establishment(0x7333, "10.45.0.4")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respA2) != ie.CauseRequestAccepted {
		t.Fatalf("smf-a same-SEID establishment was not accepted")
	}
	respC, ok := c.EstablishFrom("smf-c", establishment(0x7333, "10.45.0.5")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respC) != ie.CauseRequestAccepted {
		t.Fatalf("smf-c same-SEID establishment was not accepted")
	}
	localA2, localC := upFSEID(t, respA2), upFSEID(t, respC)
	if localA2 == localC {
		t.Fatalf("the same CP F-SEID under two associations reused local SEID %#x", localA2)
	}
	if peer, ok := c.ReportPeer(0x7111); !ok || peer != "smf-a" {
		t.Fatalf("ReportPeer(0x7111) = %q %v, want smf-a", peer, ok)
	}
	if peer, ok := c.ReportPeer(0x7222); !ok || peer != "smf-b" {
		t.Fatalf("ReportPeer(0x7222) = %q %v, want smf-b", peer, ok)
	}
	if peer, ok := c.ReportPeer(0x7333); ok {
		t.Fatalf("ReportPeer(0x7333) = %q %v, want no owner for an ambiguous CP F-SEID", peer, ok)
	}

	c.AssociationEndedFrom("smf-b", "association released by the CP function")
	if !c.Holds(localA) || c.Holds(localB) || !c.Holds(localA2) || !c.Holds(localC) {
		t.Fatal("ending smf-b did not keep exactly the other associations' sessions")
	}
	if _, ok := c.ReportPeer(0x7222); ok {
		t.Fatal("ended smf-b still resolves as the report owner")
	}

	c.AssociationEndedFrom("smf-a", "association released by the CP function")
	if c.Holds(localA) || c.Holds(localA2) || !c.Holds(localC) {
		t.Fatal("ending smf-a did not keep smf-c's session")
	}
}

func TestAnotherSMFOfTheSetCanDeleteASession(t *testing.T) {
	c := New(testConfig(), &discardApplier{}, quietLogger())
	resp, ok := c.EstablishFrom("smf-a", establishment(0x7444, "10.45.0.6")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp) != ie.CauseRequestAccepted {
		t.Fatal("establishment was not accepted")
	}
	local := upFSEID(t, resp)
	del := message.NewSessionDeletionRequest(0, 0, local, 2, 0)
	if got := cause(t, c.DeleteFrom("smf-b", del)); got != ie.CauseRequestAccepted {
		t.Fatalf("deletion from another SMF answered cause %d, want accepted", got)
	}
	if c.Holds(local) {
		t.Fatal("session still held after a deletion from another SMF")
	}
}

func TestEndingOneAssociationRemovesItsSessionsFromTheCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	j, _ := checkpointJournal(t, path)
	c := New(testConfig(), &discardApplier{}, quietLogger())
	c.Checkpoint(j)

	respA, ok := c.EstablishFrom("smf-a", establishment(0x7511, "10.45.0.7")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respA) != ie.CauseRequestAccepted {
		t.Fatal("smf-a establishment was not accepted")
	}
	localA := upFSEID(t, respA)
	respB, ok := c.EstablishFrom("smf-b", establishment(0x7512, "10.45.0.8")).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respB) != ie.CauseRequestAccepted {
		t.Fatal("smf-b establishment was not accepted")
	}
	localB := upFSEID(t, respB)

	c.AssociationEndedFrom("smf-a", "association released by the CP function")
	j.compactions.Wait()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("checkpoint disappeared: %v", err)
	}

	restarted := New(testConfig(), &discardApplier{}, quietLogger())
	restarted.Checkpoint(j)
	if err := restarted.Restore(j); err != nil {
		t.Fatalf("replaying the checkpoint: %v", err)
	}
	if restarted.Holds(localA) || !restarted.Holds(localB) {
		t.Fatalf("restored sessions A=%v B=%v, want only B", restarted.Holds(localA), restarted.Holds(localB))
	}
}

func TestReportsCarryOwningAssociationWhenCPSEIDsMatch(t *testing.T) {
	rec := &recorder{}
	c := New(testConfig(), rec, quietLogger())
	base, traffic := time.Unix(1_700_000_000, 0), time.Unix(1_700_000_000, 0).Add(time.Second)
	first, ok := c.EstablishFrom("smf-a", urrSession(0x7333, 0x2501, "10.45.2.1", 7, quotaURR(7, 100))).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, first) != ie.CauseRequestAccepted {
		t.Fatal("smf-a establishment was not accepted")
	}
	second, ok := c.EstablishFrom("smf-c", urrSession(0x7333, 0x2502, "10.45.2.2", 7, quotaURR(7, 100))).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, second) != ie.CauseRequestAccepted {
		t.Fatal("smf-c establishment was not accepted")
	}
	seids := []uint64{upFSEID(t, first), upFSEID(t, second)}
	ctx := context.Background()
	if reports := c.EvaluateAll(ctx, base); len(reports) != 0 {
		t.Fatalf("the tick before traffic returned %d reports, want none", len(reports))
	}
	rec.counts = map[string][]bess.RuleCount{testConfig().Up.Counters: measuredRules(t, c, seids)}
	reports := c.EvaluateAll(ctx, traffic)
	if len(reports) != 2 {
		t.Fatalf("traffic tick returned %d reports, want two", len(reports))
	}
	got := map[uint64]string{}
	for _, r := range reports {
		got[r.SEID] = r.Peer
	}
	if got[seids[0]] != "smf-a" || got[seids[1]] != "smf-c" {
		t.Fatalf("report peers = %v, want %d->smf-a %d->smf-c", got, seids[0], seids[1])
	}
}
