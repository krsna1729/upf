// SPDX-License-Identifier: BSD-3-Clause

// Command modesmf is the SMF of ci/all-modes.sh: it associates with a
// running upfd and runs ci/scenario's procedure, every mode's sessions and the
// Mode 6 handover, handing each phase to the lane through -handshake.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/krsna1729/upf/ci/scenario"
)

func run() error {
	upf := flag.String("upf", "127.0.0.1:8805", "upfd's N4 address")
	handshake := flag.String("handshake", "", "directory of the phase handshake with the lane")
	var l scenario.Local
	var p scenario.Peers
	flag.StringVar(&l.N3, "n3", "", "the UPF's N3 address")
	flag.StringVar(&l.N9, "n9", "", "the UPF's N9 address")
	flag.StringVar(&p.GNB, "gnb", "", "a gNB")
	flag.StringVar(&p.GNB2, "gnb2", "", "another gNB: S8's, and Mode 6's target side")
	flag.StringVar(&p.UPF, "peer-upf", "", "the PSA the N9 and N19 tunnels go to")
	flag.StringVar(&p.UPF2, "peer-upf2", "", "the I-UPF upstream of Modes 3 and 4")
	flag.Parse()
	smf, err := scenario.Associate(*upf)
	if err != nil {
		return err
	}
	defer smf.Close()
	return scenario.Run(smf, p, l, *handshake, nil)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "modesmf:", err)
		os.Exit(1)
	}
}
