// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"testing"
	"time"

	"github.com/krsna1729/upf/internal/routetarget"
)

func TestRouteBridgeSpec(t *testing.T) {
	s, err := parseRouteBridge("module=upf,router=transport,domain=2,ids=1024-2047,iface=eth0:1,iface=eth1:2,groups=3-8,table=100,resync=0s")
	if err != nil {
		t.Fatal(err)
	}
	if s.module != "upf" || s.side != routetarget.Transport || s.cfg.Domain != 2 || len(s.own.Domains) != 1 ||
		s.own.Domains[0] != 2 || s.own.FirstID != 1024 || s.own.LastID != 2047 || s.own.FirstGroup != 3 || s.own.LastGroup != 8 || s.cfg.Table != 100 ||
		s.cfg.Resync != 0 || s.cfg.Interfaces["eth0"] != 1 || s.cfg.Interfaces["eth1"] != 2 {
		t.Fatalf("%+v", s)
	}
	if s, err = parseRouteBridge("module=rt_transport,domain=1,ids=1-9,iface=d1:1"); err != nil ||
		s.side != routetarget.Native || s.own.FirstGroup != 0 || s.own.LastGroup != 0 || s.cfg.Table != 254 || s.cfg.Resync != 30*time.Second {
		t.Fatalf("defaults %+v %v", s, err)
	}
	for _, bad := range []string{
		"domain=1,ids=1-9,iface=d1:1",                      // no module
		"module=rt,ids=1-9,iface=d1:1",                     // no domain: never a silent domain 0
		"module=rt,domain=1,iface=d1:1",                    // no ids
		"module=rt,domain=1,ids=1-9",                       // no interface
		"module=rt,domain=1,ids=9-1,iface=d1:1",            // empty range
		"module=rt,domain=1,ids=0-9,iface=d1:1",            // id 0
		"module=rt,domain=1,domain=2,ids=1-9,iface=d1:1",   // twice
		"module=rt,domain=1,ids=1-9,iface=d1:1,iface=d1:2", // one interface, two ids
		"module=upf,router=n6,domain=1,ids=1-9,iface=d1:1", // no such router
		"module=rt,domain=1,ids=1-9,iface=d1:1,resync=-1s", // negative interval
		"module=rt,domain=1,ids=1-9,iface=d1:1,next-hop=1", // unknown key
		"module=rt,domain=1,ids=1-4294967296,iface=d1:1",   // beyond 32 bits
		"module=rt,domain=1,ids=1-9,iface=d1:1,groups=0-4", // group 0
		"module=rt,domain=1,ids=1-9,iface=d1:1,groups=4-1", // empty range
		"module=rt,domain=1,ids=1-9,iface=d1:1,groups=4",   // no range
	} {
		if _, err := parseRouteBridge(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
