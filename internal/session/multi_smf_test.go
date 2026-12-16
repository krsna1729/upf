package session

import (
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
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
