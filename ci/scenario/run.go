// SPDX-License-Identifier: BSD-3-Clause

package scenario

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The names Mode 6's two forwarding F-TEIDs are handed to a lane by, as
// teid-<name> in the handshake directory: S10's from the source RAN, S13's
// from the source UPF.
const (
	ChosenS10 = "s10fwd"
	ChosenS13 = "s13fwd"
)

// Run is the lanes' one procedure: every mode's sessions first, then the phases
// of Mode 6's handover on S10 and S13 (TS 23.502 4.9.1.3) with every other
// session live, each handed to the lane through Pass: established, forward,
// switched, released. ready, when set, runs once every session is established.
func Run(c N4, p Peers, l Local, handshake string, ready func() error) error {
	seids := map[uint64]uint64{}
	for _, m := range Modes(p) {
		for _, s := range m.Sessions {
			seid, err := Establish(c, s, l)
			if err != nil {
				return fmt.Errorf("mode %d: %w", m.Number, err)
			}
			seids[s.SEID] = seid
			fmt.Printf("scenario: established: Mode %d (%s): %s (SEID %d)\n", m.Number, m.Name, s.Name, seid)
		}
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	// The lane drives Modes 1 to 5, N19, and Mode 6's steady state (S13's
	// downlink held) with every session above live.
	const within = 5 * time.Minute
	if err := Pass(handshake, "established", within); err != nil {
		return err
	}

	// Mode 6 preparation (TS 23.502 4.9.1.3.2): 11b at the target UPF (S13),
	// then 11d at the source UPF (S10), each answering the F-TEID it chose.
	seid10, seid13 := seids[SEID10], seids[SEID13]
	for _, f := range []struct {
		step, chosen string
		seid         uint64
		teid         uint32
	}{
		{"11b: S13's forwarding tunnel to the target RAN", ChosenS13, seid13, TargetForwardTEID},
		{"11d: S10's forwarding tunnel to the target UPF", ChosenS10, seid10, ForwardTEID},
	} {
		resp, err := Modify(c, CreateForwarding(f.seid, "internet", f.teid, p.GNB2), "Mode 6 "+f.step)
		if err != nil {
			return err
		}
		teid, addr, err := Forwarding(resp)
		if err != nil {
			return fmt.Errorf("Mode 6 %s: %w", f.step, err)
		}
		// The forwarding PDR is typed N3 for data forwarding: its F-TEID is
		// the N3 endpoint's, where the forwarded downlink arrives.
		if addr != l.N3 {
			return fmt.Errorf("Mode 6 %s: the UP chose an F-TEID on %s, want the N3 endpoint %s", f.step, addr, l.N3)
		}
		if handshake != "" {
			if err := os.WriteFile(filepath.Join(handshake, "teid-"+f.chosen), []byte(fmt.Sprint(teid)), 0o644); err != nil {
				return err
			}
		}
		fmt.Printf("scenario: Mode 6 %s: the UP chose F-TEID %#x on %s\n", f.step, teid, addr)
	}
	// Execution (4.9.1.3.3): step 3b's forwarding, then 8a.
	if err := Pass(handshake, "forward", within); err != nil {
		return err
	}
	if _, err := Modify(c, SwitchDownlink(seid13, DLTEID13, p.GNB2), "Mode 6 8a: S13's downlink to the target RAN"); err != nil {
		return err
	}
	// Step 11: the SMF starts its indirect data forwarding timer.
	expiry := time.Now().Add(ForwardingTimer)
	fmt.Println("scenario: Mode 6 8a: S13's downlink FAR forwards to the target RAN; the forwarding timer started")
	if err := Pass(handshake, "switched", within); err != nil {
		return err
	}
	// The SMF's indirect data forwarding timer: 13a releases the source UPF's
	// session, 15a the target UPF's forwarding resources.
	time.Sleep(time.Until(expiry))
	if err := Release(c, seid10, "Mode 6 13a: releasing S10"); err != nil {
		return err
	}
	if _, err := Modify(c, ReleaseForwarding(seid13), "Mode 6 15a: releasing S13's forwarding PDR and FAR"); err != nil {
		return err
	}
	fmt.Println("scenario: Mode 6: timer expired; S10 released (13a), S13's forwarding resources removed (15a)")
	// The lane checks the release and replays every earlier phase: no later
	// session or modification may have overwritten an earlier one.
	if err := Pass(handshake, "released", within); err != nil {
		return err
	}
	fmt.Println("scenario: every mode's sessions were held live to the end: 1, 2, 3, 4, 5 with N19, 6")
	return nil
}
