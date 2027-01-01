// SPDX-License-Identifier: BSD-3-Clause

// Command modesmf is the SMF of ci/all-modes.sh: it associates with a
// running upfd and runs ci/scenario's procedure, every mode's sessions and the
// Mode 6 handover, then the 3GPP access going down and coming back, which it
// writes to the daemon as the operator would. It hands each phase to the lane
// through -handshake.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/krsna1729/upf/ci/scenario"
	"github.com/krsna1729/upf/internal/bess"
)

func run() error {
	upf := flag.String("upf", "127.0.0.1:8805", "upfd's N4 address")
	handshake := flag.String("handshake", "", "directory of the phase handshake with the lane")
	daemon := flag.String("bess", "", "bessd's gRPC address")
	health := flag.String("health", "", "the resource of the accesses' health records")
	var l scenario.Local
	var p scenario.Peers
	flag.StringVar(&l.N3, "n3", "", "the UPF's N3 address")
	flag.StringVar(&l.N9, "n9", "", "the UPF's N9 address")
	flag.StringVar(&p.GNB, "gnb", "", "a gNB")
	flag.StringVar(&p.GNB2, "gnb2", "", "another gNB: S8's, and Mode 6's target side")
	flag.StringVar(&p.UPF, "peer-upf", "", "the PSA the N9 and N19 tunnels go to")
	flag.StringVar(&p.UPF2, "peer-upf2", "", "the I-UPF upstream of Modes 3 and 4")
	flag.StringVar(&l.N3v6, "n3-v6", "", "the UPF's N3 IPv6 address")
	flag.StringVar(&l.N9v6, "n9-v6", "", "the UPF's N9 IPv6 address")
	flag.StringVar(&p.GNBv6, "gnb-v6", "", "an IPv6 gNB")
	flag.StringVar(&p.UPFv6, "peer-upf-v6", "", "an IPv6 UPF on N9")
	flag.Parse()
	smf, err := scenario.Associate(*upf)
	if err != nil {
		return err
	}
	defer smf.Close()
	for _, s := range scenario.Transport(p) {
		if _, err := scenario.Establish(smf, s, l); err != nil {
			return err
		}
	}
	if err := scenario.Run(smf, p, l, *handshake, nil); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	client, err := bess.Dial(ctx, *daemon)
	if err != nil {
		return err
	}
	defer client.Close()
	for _, step := range []struct {
		phase string
		up    bool
	}{{"access-down", false}, {"access-up", true}} {
		err := client.Apply(ctx, bess.Change{
			Resource: *health,
			Key: bess.Fields(struct {
				HealthID int `json:"health_id"`
			}{scenario.HealthTGPP}),
			Value: bess.Fields(struct {
				Available bool `json:"available"`
			}{step.up}),
		})
		if err != nil {
			return fmt.Errorf("the 3GPP access, available %v: %w", step.up, err)
		}
		if err := scenario.Pass(*handshake, step.phase, time.Minute); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "modesmf:", err)
		os.Exit(1)
	}
}
