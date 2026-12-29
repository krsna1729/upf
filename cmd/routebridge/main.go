// SPDX-License-Identifier: BSD-3-Clause

// Command routebridge mirrors Linux unicast routes into one BESS Router
// resource and route domain. It is intended to sit next to FRR or another
// routing daemon: FRR selects routes in the kernel, and this bridge publishes
// them to the dataplane without owning route selection.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routebridge"
)

type ifaceFlags map[string]uint32

func (m ifaceFlags) String() string {
	var parts []string
	for name, id := range m {
		parts = append(parts, fmt.Sprintf("%s=%d", name, id))
	}
	return strings.Join(parts, ",")
}

func (m ifaceFlags) Set(v string) error {
	name, raw, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return errors.New("want name=bess-interface-id")
	}
	id, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || id == 0 {
		return fmt.Errorf("interface id %q is not a positive integer", raw)
	}
	m[name] = uint32(id)
	return nil
}

func main() {
	var (
		addr    = flag.String("bess", "", "bessd control endpoint (unix path or host:port)")
		router  = flag.String("router", "rt_transport", "BESS Router module name")
		domain  = flag.Uint("domain", 1, "BESS route domain")
		table   = flag.Uint("table", 254, "Linux routing table to mirror")
		base    = flag.Uint("next-hop-base", 1024, "first id in the bridge's exclusive neighbor range")
		last    = flag.Uint("next-hop-last", 0, "last reserved id, inclusive; explicitly set to recover previous bindings")
		tlsCA   = flag.String("bess-tls-ca", "", "PEM CA that signed bessd's certificate: dial -bess over TLS 1.3. Empty: plaintext")
		tlsCert = flag.String("bess-tls-cert", "", "PEM client certificate for a bessd that requires mutual TLS (with -bess-tls-key)")
		tlsKey  = flag.String("bess-tls-key", "", "PEM private key for -bess-tls-cert")
		ifaces  = ifaceFlags{}
	)
	flag.Var(ifaces, "iface", "Linux interface name to Router interface id (repeatable, name=id)")
	flag.Parse()
	if *addr == "" {
		log.Fatal("routebridge: -bess is required")
	}
	if *base == 0 || *base > math.MaxUint32 || *last > math.MaxUint32 || *domain > math.MaxUint32 || *table > math.MaxUint32 {
		log.Fatal("routebridge: invalid next-hop range, table or domain")
	}
	if len(ifaces) == 0 {
		log.Fatal("routebridge: at least one -iface name=id is required")
	}
	if *tlsCA == "" && (*tlsCert != "" || *tlsKey != "") {
		log.Fatal("routebridge: -bess-tls-cert and -bess-tls-key need -bess-tls-ca")
	}
	var dial []grpc.DialOption
	if *tlsCA != "" {
		creds, err := bess.TLSCredentials(*tlsCA, *tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("routebridge: %v", err)
		}
		dial = append(dial, grpc.WithTransportCredentials(creds))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	client, err := bess.Dial(dialCtx, *addr, dial...)
	cancel()
	if err != nil {
		log.Fatalf("routebridge: %v", err)
	}
	defer client.Close()

	nl, err := routebridge.OpenNetlink()
	if err != nil {
		log.Fatalf("routebridge: %v", err)
	}
	defer nl.Close()

	bridge, err := routebridge.Attach(ctx, routebridge.Config{
		Router:      *router,
		Domain:      uint32(*domain),
		Table:       uint32(*table),
		Interfaces:  ifaces,
		NextHopBase: uint32(*base),
		NextHopLast: uint32(*last),
	}, client)
	if err != nil {
		log.Fatalf("routebridge: %v", err)
	}
	if err := nl.Run(ctx, bridge.Replace, bridge.ApplyEvent); err != nil {
		log.Fatalf("routebridge: %v", err)
	}
}
