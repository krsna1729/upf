// Command upfd is the UPF controller: it terminates PFCP (N4) towards the SMF
// and drives BESS over control_v2 with the Go SDK.
//
// With -bess it dials bessd, reads the daemon's schema, and compiles every
// session the SMF establishes into dataplane resources in one transaction
// (internal/session). Without it the daemon runs as a pure N4 node: session
// messages are refused with a Cause, which is what a test of the wire
// behaviour wants.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	"github.com/wmnsk/go-pfcp/ie"
	"google.golang.org/grpc"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/n4"
	"github.com/krsna1729/upf/internal/session"
	"github.com/krsna1729/upf/internal/steer"
)

// The release build sets these with -ldflags -X.
var (
	version      = "dev"
	revision     = "unknown"
	bessRevision = "unknown"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "upfd:", err)
		os.Exit(1)
	}
}

func run() error {
	n4Addr := flag.String("n4", "0.0.0.0:8805", "PFCP (N4) UDP listen address")
	nodeID := flag.String("node-id", "", "Node ID this UP function advertises (IP address or FQDN); default: the -n4 address")
	showVersion := flag.Bool("version", false, "print the version and exit")
	showSBOM := flag.Bool("sbom", false, "print the packaged release SBOM and exit")
	level := flag.String("log-level", "info", "log level: debug, info, warn, error")

	bessAddr := flag.String("bess", "", "bessd's control_v2 gRPC address (host:port, or unix:PATH for a co-located bessd); empty: no datapath, sessions are refused")
	bessTLSCA := flag.String("bess-tls-ca", "",
		"PEM CA that signed bessd's certificate: dial -bess over TLS 1.3. The certificate must name the -bess host (localhost for unix:). Empty: plaintext")
	bessTLSCert := flag.String("bess-tls-cert", "", "PEM client certificate for a bessd that requires mutual TLS (with -bess-tls-key)")
	bessTLSKey := flag.String("bess-tls-key", "", "PEM private key for -bess-tls-cert")
	var fteidAddresses entryList
	flag.Var(&fteidAddresses, "fteid-address",
		"repeatable endpoint=<id>,reference=<n3|n9>,transport-domain=<id>,source=<access|core>[,instance=<name>][,ipv4=<addr>][,ipv6=<addr>]; without instance it serves every -instances entry; config/environment entries are ';'-separated")
	maxPDRs := flag.Uint("max-pdrs", 64,
		"the most PDRs one session may hold: an establishment or a modification "+
			"that would grow past it is refused; a drop PDR takes no action id, so "+
			"the action space does not bound the count (UG-R10)")
	maxRecords := flag.Uint("max-records", 64,
		"the most records of each other kind one session may hold -- FARs, QERs, "+
			"URRs, BARs and MARs, each kind counted on its own: a request that "+
			"would grow a kind past it is refused. Every one of these is a slab "+
			"slot, a store blob and a snapshot copy, and the SMF chooses the count; "+
			"a removed QER or MAR counts against its kind until the transaction "+
			"that erases it lands (UG-R10)")
	n6NextHop := flag.Uint("n6-next-hop", 1, "the Router next hop an uplink forward leaves by")
	n3NextHop := flag.Uint("n3-next-hop", 2,
		"the Router next hop a downlink forward leaves by: the encap's gate "+
			"(the classifier's result names it)")
	accessNextHop := flag.Uint("access-next-hop", 0,
		"the Router next hop a forward whose FAR names Destination Interface Access "+
			"(TS 29.244 8.2.24, value 0) leaves by, whichever direction the PDR is on: the "+
			"encap, on a downlink forward, and the indirect-forwarding tunnel on an uplink "+
			"one. 0 (the default): the downlink direction's own -n3-next-hop, which is what "+
			"a deployment without uplink forwarding needs")
	instances := flag.String("instances", "",
		"the deployment's network instances (TS 29.244 8.2.4), ';'-separated, each "+
			"\"name=<instance>,domain=<route domain>[,next-hop=<id>][,tunnel-next-hop=<id>]\"+"+
			"\"[,access-next-hop=<id>][,sgi-lan-next-hop=<id>][,vn-next-hop=<id>][,pool=<prefix>][,arp=<module>]\"+"+
			"\"[,arp-mac=<xx:xx:xx:xx:xx:xx>]\"; the *-next-hop keys are the instance's "+
			"egresses, one per FAR Destination Interface value (8.2.24) and per outer header "+
			"creation: a plain forward toward Core, a tunnel toward Core, a tunnel toward Access "+
			"(N3 or N9), one toward the service LAN and one that re-enters the subscriber side. "+
			"With a destination-mode graph (rt's mode ROUTE_MODE_DESTINATION) the *-next-hop keys are "+
			"unnecessary (the Router's routes are the egress table) and an instance line may name no "+
			"egress; its domains must be below rt's max_domains. empty: the "+
			"one-instance deployment, where no PDI's Network Instance is read")
	steerSpec := flag.String("steer", "",
		"the N6/N3 RSS hash (and RETA-index allocator): \"key=<hex>,index-bits=<log2 RETA size>,"+
			"v4-offset=<bytes>,v6-offset=<bytes>,v6-prefix=<bits hashed: 32,40,48,56,64,96 or 128>"+
			"[,teid-offset=<bytes>, default 0]\"; the offsets are where the NIC puts the destination "+
			"address or TEID in its hash input. upfd reports the -instances pool spread and allocates "+
			"UPF-chosen identifiers at the owner index, exporting steering metrics. empty: no report "+
			"or steering allocation")
	steerWorkersSpec := flag.String("steer-workers", "",
		"optional RETA-to-worker layout for weighted owner placement and per-worker metrics; requires -steer: "+
			"\"worker=<id>,weight=<n>,indices=<a-b>[,indices=<a-b>...]\" entries separated by ';', covering "+
			"every RETA index exactly once; weight defaults to 1")
	pathResponder := flag.String("gtpu-path-monitor", "on",
		"on: feed N3/N9 path failure and recovery reports (TS 23.007 20.3.1, TS 23.527 5.4) from the Echo Responses "+
			"the graph's tracking responder records, with Echo Requests sent through its cp_marker* ports; with -bess "+
			"the graph must have both. off: no path monitoring")
	pathInterval := flag.Duration("gtpu-echo-interval", minEchoInterval,
		"minimum time between new GTP-U Echo Requests per active path (at least 60s)")
	pathT3 := flag.Duration("gtpu-echo-t3", time.Second, "GTP-U Echo T3-RESPONSE timeout")
	pathN3 := flag.Int("gtpu-echo-n3", 5, "GTP-U Echo N3-REQUESTS maximum number of attempts per Echo Request")
	pathRecovery := flag.Duration("gtpu-path-recovery-window", 3*time.Minute,
		"maximum reported outage duration eligible for a GTP-U path recovery report; match the SMF's policy (0: do not report recovery)")
	metricsAddr := flag.String("metrics", "",
		"serve this node's own numbers (Prometheus text format) on host:port; "+
			"empty: no endpoint")
	sessionWorkers := flag.Int("session-workers", 1,
		fmt.Sprintf("how many PFCP session messages are handled at once (1..%d), each session's in arrival order; "+
			"1 handles them in the socket read loop; more overlaps different sessions' dataplane transactions",
			n4.MaxSessionWorkers))
	n4ReceiveBuffer := flag.Int("n4-receive-buffer", 4<<20,
		"bytes of socket receive buffer for the N4 socket: what holds the PFCP requests "+
			"that arrive while every session worker is busy (Linux caps it at "+
			"net.core.rmem_max; upfd logs what it got). 0: the system default")
	heapAdmission := flag.Float64("heap-admission", defaultHeapAdmission,
		"refuse new sessions (cause 75, no resources available) while the heap the last "+
			"collection kept live is over this share of the Go memory limit (the cgroup's, "+
			"less a headroom, or GOMEMLIMIT); modifications and deletions are never refused "+
			"for it. 0: admit every session")
	urrInterval := flag.Duration("urr-interval", time.Second,
		"usage reporting interval and minimum reconciliation interval for missed BESS report wakeups "+
			"(0: never, so URRs, Error Indications and End Markers report nothing, a REEMR URR is refused, and a graph that buffers "+
			"refuses to start)")
	checkpointPath := flag.String("checkpoint", "",
		"the session checkpoint file (docs/design.md's restart wall): every applied "+
			"session message is journalled to it before the SMF is answered, and a restart "+
			"replays it before the PFCP socket opens, keeping the sessions and the "+
			"Recovery Time Stamp the SMF knows; empty: every start is a clean slate")
	// The config file's own flag: its value is read back from the flag set
	// (applyLayers), because it must be layered like any other flag before the
	// file it names is read.
	flag.String(configFlag, "",
		"a JSON config file carrying the same settings as these flags, keyed by flag name: "+
			"{\"n4\": \"0.0.0.0:8805\", \"instances\": \"name=internet,domain=0,next-hop=1\"}. "+
			"Optional: with no path named here (or in UPFD_CONFIG), no file is read, and one "+
			"that is named must be readable. Every flag is also settable in the environment "+
			"as UPFD_<FLAG> (upper case, '-' becomes '_'): the command line wins over the "+
			"environment, which wins over the file, which wins over the flag's own default")
	var routeBridgeFlag entryList
	flag.Var(&routeBridgeFlag, "route-bridge",
		"repeatable: mirror one Linux routing table into one domain of a router the graph holds: "+
			"module=NAME[,router=inner|transport],domain=N,ids=FIRST-LAST,iface=LINUX:ID[,iface=...][,groups=FIRST-LAST][,table=254][,resync=30s]. "+
			"router= selects an appliance's router; without it NAME is a Router module. The ids are next-hop ids "+
			"nobody else uses in that router; groups= are its next-hop group ids, without which new multipath routes are "+
			"withheld; upfd is the only dynamic writer of the domain. Two bridges on one router need their own domain, ids "+
			"and groups (docs/route-bridge.md). Config/environment entries are ';'-separated. Empty: no bridge")
	printConfig := flag.Bool("print-config", false,
		"print the effective settings -- every flag's value after the command line, the "+
			"environment and -config's file were applied -- in -config's own JSON format, "+
			"and exit")
	registerRemovedFlags(flag.CommandLine)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(),
			"upfd: the UPF controller -- PFCP (N4) towards the SMF, BESS over control_v2.\n\n"+
				"The dataplane's shape -- which modules serve which role, the PDR key, the route\n"+
				"mode, the table sizes, what is tracked -- is read from the graph applied to\n"+
				"bessd, and logged at startup (docs/datapath.md).\n\n"+
				"Settings come from three places, highest first: the command line, the\n"+
				"environment (UPFD_<FLAG>: upper case, '-' as '_'), and the optional JSON\n"+
				"config file -config names. Each fills only the flags the sources above it\n"+
				"left alone, and -print-config prints the result.\n\n")
		printDefaults(flag.CommandLine)
	}
	flag.Parse()

	// Which flags any source named -- the command line, the environment or the
	// config file: an override is a flag a source named, not one whose value
	// happens to differ from its default. Release metadata needs no config.
	if !*showVersion && !*showSBOM {
		if _, err := applyLayers(flag.CommandLine); err != nil {
			return err
		}
	}
	if *showVersion {
		fmt.Printf("upfd %s (commit %s, BESS %s)\n", version, revision, bessRevision)
		return nil
	}
	if *showSBOM {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(filepath.Dir(exe), "upf.sbom.json"))
		if err != nil {
			return fmt.Errorf("read release SBOM: %w", err)
		}
		defer f.Close()
		_, err = io.Copy(os.Stdout, f)
		return err
	}
	if *printConfig {
		// The effective settings, in the file's own format, and nothing else:
		// this is the way to see what a deployment resolves to and the way to
		// write the first config file.
		out, err := effectiveConfig(flag.CommandLine)
		if err != nil {
			return err
		}
		fmt.Printf("%s\n", out)
		return nil
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*level)); err != nil {
		return fmt.Errorf("log level %q: %w", *level, err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	applyMemoryLimit(log)
	if *heapAdmission < 0 || *heapAdmission > 1 {
		return fmt.Errorf("-heap-admission %v is 0..1", *heapAdmission)
	}
	heap := newHeapGauge()

	id := *nodeID
	if id == "" {
		host, _, err := net.SplitHostPort(*n4Addr)
		if err != nil {
			return fmt.Errorf("n4 address %q: %w", *n4Addr, err)
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() {
			return fmt.Errorf("n4 address %q carries no address to use as the Node ID: set -node-id", *n4Addr)
		}
		id = ip.String()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := n4.Config{NodeID: id, Listen: *n4Addr, Logger: log, SessionWorkers: *sessionWorkers,
		ReceiveBuffer: *n4ReceiveBuffer}
	// The checkpoint (docs/design.md's restart wall). It is opened first: the
	// Recovery Time Stamp it carries decides what the association answer tells
	// the SMF, and that answer is built before the socket opens.
	var (
		checkpoint *session.Journal
		// restored is whether this run put the journal's sessions back: it
		// decides the Recovery Time Stamp the association answer carries, and
		// the journal's own record is not a second source for it -- a run whose
		// restore failed clears the file and writes the stamp it advertises.
		restored bool
	)
	if *checkpointPath != "" {
		j, err := session.OpenJournal(*checkpointPath)
		if err != nil {
			return err
		}
		defer j.Close()
		checkpoint = j
	}
	if *bessAddr == "" && (*bessTLSCA != "" || *bessTLSCert != "" || *bessTLSKey != "") {
		return errors.New("-bess-tls-ca, -bess-tls-cert and -bess-tls-key need -bess")
	}
	bridgeSpecs, err := parseRouteBridges(routeBridgeFlag)
	if err != nil {
		return err
	}
	if len(bridgeSpecs) != 0 && *bessAddr == "" {
		return errors.New("-route-bridge needs -bess")
	}
	var (
		steerHash     *steer.Hash
		steerWorkers  []session.SteerWorker
		steerWorkerOf []uint16
	)
	if *steerSpec != "" {
		if *bessAddr == "" {
			return errors.New("-steer needs -bess: it reports on the session layer's -instances pools")
		}
		h, err := parseSteer(*steerSpec)
		if err != nil {
			return fmt.Errorf("-steer: %w", err)
		}
		steerHash = &h
	}
	if *steerWorkersSpec != "" {
		if steerHash == nil {
			return errors.New("-steer-workers needs -steer")
		}
		var err error
		steerWorkers, steerWorkerOf, err = parseSteerWorkers(*steerWorkersSpec, *steerHash)
		if err != nil {
			return fmt.Errorf("-steer-workers: %w", err)
		}
	}
	if *pathResponder != "on" && *pathResponder != "off" {
		return fmt.Errorf("-gtpu-path-monitor %q is on or off", *pathResponder)
	}
	var pathModule string
	// The session layer, when there is one: the metrics endpoint reports what
	// it holds whatever the run, and the reporting loop needs it to exist.
	var compiler *session.Compiler
	var admission *heapAdmissionRecovery
	var paths *pathMonitor
	var pathClient *bess.Client
	var reportClient *bess.Client
	var reportSources reportEventSources
	var routes []*routeBridge
	if *bessAddr != "" {
		var dial []grpc.DialOption
		if *bessTLSCA != "" {
			creds, err := bess.TLSCredentials(*bessTLSCA, *bessTLSCert, *bessTLSKey)
			if err != nil {
				return err
			}
			dial = append(dial, grpc.WithTransportCredentials(creds))
		} else if *bessTLSCert != "" || *bessTLSKey != "" {
			return errors.New("-bess-tls-cert and -bess-tls-key need -bess-tls-ca")
		}
		client, err := bess.Dial(ctx, *bessAddr, dial...)
		if err != nil {
			return err
		}
		defer client.Close()
		applied, err := client.AppliedGraph(ctx)
		if err != nil {
			return err
		}
		for _, spec := range bridgeSpecs {
			// Stopped before the client closes: the deferred calls run in
			// reverse order. It writes nothing until started below.
			bridge, err := attachRouteBridge(ctx, client.SDK(), spec, log)
			if err != nil {
				return err
			}
			defer bridge.stop()
			routes = append(routes, bridge)
		}
		graph, binding, err := graphConfig(applied, graphArgs{
			fteidAddresses: fteidAddresses,
			maxPDRs:        uint32(*maxPDRs),
			maxRecords:     uint32(*maxRecords),
			n6NextHop:      uint32(*n6NextHop), n3NextHop: uint32(*n3NextHop),
			accessNextHop: uint32(*accessNextHop),
			instances:     *instances,
		})
		if err != nil {
			return err
		}
		if steerHash != nil {
			maxTEIDs := graph.MaxTEIDs
			if maxTEIDs == 0 {
				maxTEIDs = 1 << 16
			}
			if uint64(maxTEIDs) > uint64(1)<<uint(32-steerHash.IndexBits) {
				return fmt.Errorf("-steer: index-bits=%d leaves %d TEID values, fewer than the graph's %d F-TEIDs",
					steerHash.IndexBits, uint64(1)<<uint(32-steerHash.IndexBits), maxTEIDs)
			}
			graph.Steer = &session.Steer{Hash: *steerHash, Workers: steerWorkers, WorkerOf: steerWorkerOf}
			if err := session.ValidateSteerGraph(applied, graph.Steer); err != nil {
				return fmt.Errorf("-steer: %w", err)
			}
			binding = binding.WithSteer(graph.Steer)
			reportSteering(log, *steerHash, graph.Instances)
			if len(steerWorkers) != 0 {
				parts := make([]string, 0, len(steerWorkers))
				for _, w := range steerWorkers {
					parts = append(parts, fmt.Sprintf("%d(weight %d)", w.ID, w.Weight))
				}
				log.Info("steering workers", "workers", strings.Join(parts, ","))
			}
		}
		for _, r := range binding.Roles {
			if r.Module != "" {
				log.Info("graph binding", "role", r.Role, "module", r.Module)
			} else {
				log.Info("graph binding", "role", r.Role, "absent", r.Off)
			}
		}
		log.Info("graph binding", "target", binding.Target, "route_mode", graph.RouteMode,
			"max_domains", binding.MaxDomains, "max_actions", graph.MaxActions, "max_policies", graph.MaxPolicies,
			"max_meters", graph.MaxMeters, "max_teids", graph.MaxTEIDs, "digest", binding.Digest())
		// A buffering deployment must say how often its counters are read, and it
		// is refused before anything is swept, replayed or listened on.
		if graph.Buffering != nil && *urrInterval <= 0 {
			return fmt.Errorf("buffering (the %q store) needs a positive -urr-interval: the Downlink Data Report is what that loop's reading of the buffering counters owes the SMF",
				graph.Buffering.Store)
		}
		if *urrInterval <= 0 && (graph.GTPUErrors != "" || graph.GTPUEndMarkers != "") {
			// Reporting is explicitly disabled; REEMR URRs are refused.
			log.Warn("-urr-interval 0: Error Indication and End Marker reports are off",
				"errors", graph.GTPUErrors, "end_markers", graph.GTPUEndMarkers)
			graph.GTPUErrors, graph.GTPUEndMarkers = "", ""
		}
		reportClient = client
		reportSources.errors, reportSources.markers = graph.GTPUErrors, graph.GTPUEndMarkers
		if graph.Buffering != nil {
			reportSources.buffer = graph.Buffering.Counter
		}
		if *pathResponder == "on" {
			if pathModule, err = pathMonitorModule(binding, graph.EndMarker); err != nil {
				return err
			}
		}
		graph.NodeID = id
		if a, err := netip.ParseAddr(id); err == nil {
			graph.N4Addr = a
		} else if host, _, err := net.SplitHostPort(*n4Addr); err == nil {
			// An FQDN Node ID: the F-SEID still carries the address the socket
			// listens on, when it names one.
			if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
				graph.N4Addr = a
			}
		}
		if fraction := *heapAdmission; fraction > 0 {
			admission = newHeapAdmission(fraction, admittedSessionBytes, heap.read, log)
			graph.Admit = admission.admit
		}
		if pathModule != "" {
			paths, err = newPathMonitor(*pathInterval, *pathT3, *pathN3, *pathRecovery, graph.FTEIDEndpoints, log)
			if err != nil {
				return err
			}
			check, cancel := context.WithTimeout(ctx, time.Second)
			_, _, err = client.DrainEchoResponses(check, pathModule)
			cancel()
			if err != nil {
				return fmt.Errorf("GTP-U path monitor: module %q must record Echo Responses (its track_echo_responses argument), or set -gtpu-path-monitor=off: %w", pathModule, err)
			}
			graph.TransportPaths = paths.change
			pathClient = client
		}
		cfg.Sessions = session.New(graph, client, log)
		compiler = cfg.Sessions.(*session.Compiler)
		if graph.EndMarker != "" {
			// The routed End Marker and Echo ports, connected and confirmed
			// before N4 opens; a port the previous run still holds is waited for.
			check, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := compiler.PrepareTransportSockets(check)
			cancel()
			if err != nil {
				return err
			}
		}
		if admission != nil {
			recoveryCtx, cancelRecovery := context.WithCancel(ctx)
			recoveryDone := make(chan struct{})
			go func() {
				defer close(recoveryDone)
				admission.run(recoveryCtx, func() uint64 { return compiler.Stats().Deleted })
			}()
			defer func() {
				cancelRecovery()
				// runtime.GC cannot be cancelled; join any collection in flight
				// before closing the session layer's client and checkpoint.
				<-recoveryDone
			}()
		}
		// The restart wall (docs/design.md): the daemon may still hold an
		// earlier controller's sessions, and this process knows none of them --
		// they would match packets with ids nothing here can name. They go
		// before the PFCP socket opens, in transactions of a bounded size
		// (session.Compiler.Sweep). A sweep that fails is fatal, deliberately:
		// it erases in batches, so a failure leaves the tables half-erased and
		// this process cannot tell which of the earlier run's sessions still
		// match packets, and it also fails when the daemon cannot be read back
		// at all -- in both cases what the run would serve PFCP over is unknown.
		// Refusing to start keeps the node out of the association, which the
		// SMF sees and retries, instead of answering for sessions this
		// dataplane does not hold.
		if err := cfg.Sessions.(*session.Compiler).Sweep(ctx); err != nil {
			return fmt.Errorf("the startup sweep did not finish: %w", err)
		}
		// And the checkpoint goes back in, after the sweep: the replay writes
		// the sessions the journal describes, so the dataplane holds those and
		// nothing else. A journal this layer cannot read is not a checkpoint --
		// the sessions replayed from it so far are dropped and the run
		// advertises a new Recovery Time Stamp, so the SMF re-establishes
		// everything rather than the half that fitted.
		if checkpoint != nil {
			checkpoint.Bind(binding.Digest())
			if checkpoint.BindingChanged() {
				log.Warn("session checkpoint was written under another graph binding: "+
					"this run advertises a new Recovery Time Stamp and the SMF re-establishes",
					"path", *checkpointPath, "digest", binding.Digest())
			} else if _, ok := checkpoint.Recovery(); !ok {
				log.Info("session checkpoint carries no Recovery Time Stamp: "+
					"this run advertises a new one and the SMF re-establishes",
					"path", *checkpointPath)
			} else if err := compiler.Restore(checkpoint); err != nil {
				// A journal this layer cannot read is not a checkpoint: the
				// sessions replayed from it so far are dropped and the run
				// advertises a new Recovery Time Stamp, so the SMF re-establishes
				// everything rather than the half that fitted.
				log.Warn("the checkpoint could not be replayed; starting clean",
					"path", *checkpointPath, "error", err)
				compiler.AssociationEnded("the checkpoint could not be replayed")
				st := compiler.Stats()
				if st.Sessions != 0 || st.ReservedSessions != 0 {
					return errors.New("could not discard all partially restored or unresolved sessions")
				}
				if err := compiler.Sweep(ctx); err != nil {
					return fmt.Errorf("sweeping after checkpoint replay failed: %w", err)
				}
			} else {
				restored = true
			}
		}
		// The F-TEID allocation lives in the session layer, so the feature is
		// advertised only in the run that has it: without -bess this node has no
		// session layer at all and refuses every session request, and an
		// association answer promising an F-TEID it cannot allocate would be a
		// claim nothing behind it honours.
		cfg.UPFunctionFeatures = sessionUPFunctionFeatures(graph)
		ready := []any{"bess", *bessAddr, "bess_version", client.Version(),
			"daemon_epoch", client.Epoch(), "fteid_endpoints", graph.FTEIDEndpoints, "target", binding.Target}
		if graph.Instances != nil {
			ready = append(ready, "network_instances", strings.Join(graph.Instances.Names(), ","))
		}
		log.Info("session layer ready", ready...)
	} else {
		log.Warn("no -bess address: session messages are refused (no session layer)")
	}

	// The stamp the association answer will carry. With no restored checkpoint
	// it is now: the sessions this node holds are none, and an SMF that kept
	// believing in its own would be right to -- which is exactly why the stamp
	// has to move. With a restored one it is the stamp those sessions were
	// created under, and nothing was lost for the SMF to hear about.
	if checkpoint != nil {
		if err := checkpoint.Start(time.Now(), restored); err != nil {
			return err
		}
		// Attach only after cleanup and the new stamp are recorded. Otherwise
		// AssociationEnded could erase the journal while keeping the old stamp.
		if compiler != nil {
			compiler.Checkpoint(checkpoint)
		}
		stamp, _ := checkpoint.Recovery()
		cfg.RecoveryTimeStamp = stamp
		log.Info("session checkpoint", "path", *checkpointPath, "sessions_restored", restored,
			"recovery_time_stamp", stamp.UTC().Format(time.RFC3339))
	}

	srv, err := n4.New(cfg)
	if err != nil {
		return err
	}
	if err := srv.Listen(); err != nil {
		return err
	}
	log.Info("n4 listening", "addr", srv.Addr().String(), "node_id", id)

	go func() {
		<-ctx.Done()
		log.Info("shutting down")
		srv.Close()
	}()
	if paths != nil {
		pathCtx, cancel := context.WithCancel(ctx)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			paths.run(pathCtx, compiler, pathClient, pathModule, srv)
		}()
		defer func() {
			cancel()
			<-finished
		}()
	}
	if compiler != nil {
		recoveryCtx, cancel := context.WithCancel(ctx)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			compiler.RunEstablishmentRecovery(recoveryCtx)
		}()
		defer func() {
			cancel()
			<-finished
		}()
	}

	// Keep the usage clock independent of report wakeups. A positive
	// -urr-interval also enables loss reconciliation for deployed sources.
	reports := &reportStats{}
	if *urrInterval > 0 && compiler != nil {
		var watch reportWatch
		if reportSources != (reportEventSources{}) {
			watch.sources = reportSources
			watch.events, watch.errors = reportClient.SDK().WatchEvents(ctx, 0, reportClient.Epoch(),
				bufferArrivalEvent, gtpuReadyEvent, "bess.events_lost")
		}
		go reportLoop(ctx, compiler, srv, *urrInterval, reports, log, watch)
	}

	// The management endpoint: this node's own numbers, so an operator reads
	// them from the same place a scraper does. It is off unless asked for.
	if *metricsAddr != "" {
		mux, ln, err := metricsServer(*metricsAddr, metricsHandler(compiler, srv, reports, heap, admission, routes))
		if err != nil {
			return err
		}
		go func() {
			if err := mux.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("the metrics endpoint stopped", "addr", ln.Addr().String(), "error", err)
			}
		}()
		go func() {
			<-ctx.Done()
			_ = mux.Close()
		}()
		log.Info("metrics listening", "addr", ln.Addr().String())
	}
	// Routes are written only once every startup step has passed.
	for _, bridge := range routes {
		bridge.start(ctx)
	}
	return srv.Serve()
}

// reportLoop is upfd's usage reporting: on every tick, evaluate each session's
// URRs, decide what the SMF must hear, and send it. What the SMF does not
// answer is kept and tried again (reportQueue), because an unanswered send
// leaves the outcome unknown rather than known bad.
// reportSender is the half of the N4 node the reporting loop uses: one Session
// Report Request, the CP function's answer (its Cause, and the Update BAR it may
// carry), and an error when it was not answered.
type reportSender interface {
	Report(ctx context.Context, cpSEID uint64, ies ...*ie.IE) (n4.ReportAnswer, error)
}

// peerReportSender is the association-aware form of reportSender. The session
// layer knows which SMF owns a session; when two associations reuse a CP F-SEID,
// only that key identifies the right SMF.
type peerReportSender interface {
	ReportTo(ctx context.Context, peer string, cpSEID uint64, ies ...*ie.IE) (n4.ReportAnswer, error)
}

func sendReport(ctx context.Context, sender reportSender, peer string, cpSEID uint64, ies ...*ie.IE) (n4.ReportAnswer, error) {
	if s, ok := sender.(peerReportSender); ok && peer != "" {
		return s.ReportTo(ctx, peer, cpSEID, ies...)
	}
	return sender.Report(ctx, cpSEID, ies...)
}

// reportQueueDepth bounds one session's reports waiting for an answer: a CP
// function that never answers cannot grow this node's memory past the sessions
// it holds times this. Every session may hold reports -- a tick at the 1M
// target owes a report to every session whose period ends in it -- so the
// queue has no bound of its own on sessions.
const (
	reportQueueDepth = 4
	// reportWindow is how many Session Report Requests the drain keeps in
	// flight at once once the SMF has answered the tick's first: one at a time,
	// a tick's reports cost a round trip each.
	reportWindow = 64
	// reportBackoffCap is the longest a report waits before it is tried again:
	// each attempt costs the n4 layer's whole retry budget, and the tick that
	// makes it also carries the evaluation that enforces every session's quota,
	// so a silent CP function must not be sent to at the tick's rate.
	reportBackoffCap = 30 * time.Second
)

// reportBackoff is how long a held report waits after this many unanswered
// sends: doubling from one tick to the cap.
func reportBackoff(attempts int, every time.Duration) time.Duration {
	d := every
	for i := 0; i < attempts && d < reportBackoffCap; i++ {
		d *= 2
	}
	if d > reportBackoffCap {
		return reportBackoffCap
	}
	return d
}

// backoffLogged says whether an attempt should be logged: the first one, and
// then only when the count doubles -- a report an SMF never answers would
// otherwise write a log line at the tick's rate for as long as it is held.
func backoffLogged(attempts int) bool {
	return attempts == 1 || attempts&(attempts-1) == 0
}

// heldReport is one usage report the SMF has not answered yet.
type heldReport struct {
	report   session.Report
	attempts int
	next     time.Time // the earliest this one is sent again
}

// reportQueue keeps the usage reports a session's SMF has not answered. The
// Session Report Request is the one message this node initiates, and the SMF is
// owed each report it asked for: an unanswered send leaves the outcome unknown
// (the same reason the SDK asks again rather than assuming), so the report is
// kept and sent before the session's next one -- which is what keeps the
// UR-SEQNs the SMF reads in order. A *refusal* is a definite answer and is not
// retried; only silence is. A report the session's queue has no room for is
// not queued, and its usage is not lost: the session layer takes the decision
// back (Compiler.Unreport) or the session's last held report carries it.
type reportQueue struct {
	held map[uint64][]heldReport // by the session's local SEID
}

func newReportQueue() *reportQueue {
	return &reportQueue{held: map[uint64][]heldReport{}}
}

// add queues a report, or hands it back when the session already holds
// reportQueueDepth: the newest is the one turned away, because it is the one
// whose decision can still be taken back.
func (q *reportQueue) add(r session.Report) (refused *session.Report) {
	queue := q.held[r.SEID]
	if len(queue) >= reportQueueDepth {
		return &r
	}
	q.held[r.SEID] = append(queue, heldReport{report: r})
	return nil
}

// absorb adds an undelivered report's usage to the session's newest held one,
// which has not been sent yet whenever the session holds more than its head.
// It reports false when there is nothing held to carry it.
func (q *reportQueue) absorb(r session.Report) bool {
	queue := q.held[r.SEID]
	if len(queue) == 0 {
		return false
	}
	queue[len(queue)-1].report.Absorb(r)
	return true
}

// candidates sweeps held sessions only on the usage tick. An event pass
// considers only sessions with a new decision, once each, in SEID order.
func (q *reportQueue) candidates(usage bool, decided []session.Report) []uint64 {
	var out []uint64
	if usage {
		// scale: bounded by held sessions, once per usage tick.
		out = make([]uint64, 0, len(q.held))
		for seid := range q.held {
			out = append(out, seid)
		}
	} else if len(decided) != 0 {
		out = make([]uint64, 0, len(decided))
		for _, r := range decided {
			out = append(out, r.SEID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// head is the report the session has owed its SMF longest, with how many times
// it has been sent unsanswered.
func (q *reportQueue) head(seid uint64) (heldReport, bool) {
	queue := q.held[seid]
	if len(queue) == 0 {
		return heldReport{}, false
	}
	return queue[0], true
}

// done takes a session's oldest report out of the queue: the SMF answered it,
// with a Cause or with a refusal.
func (q *reportQueue) done(seid uint64) {
	queue := q.held[seid]
	if len(queue) == 0 {
		return
	}
	if len(queue) == 1 {
		delete(q.held, seid)
		return
	}
	q.held[seid] = queue[1:]
}

// cancel drops every report a session still holds, and returns how many: the
// session layer no longer has the session, so its termination report carries
// that usage instead (finding 20).
func (q *reportQueue) cancel(seid uint64) int {
	held := len(q.held[seid])
	delete(q.held, seid)
	return held
}

// sent records that the session's oldest report went out once more without an
// answer: it stays where it is, and it is tried again after the backoff.
func (q *reportQueue) sent(seid uint64, now time.Time, backoff time.Duration) {
	queue := q.held[seid]
	if len(queue) == 0 {
		return
	}
	queue[0].attempts++
	queue[0].next = now.Add(backoff)
}

func (w reportWatch) logEnd(ctx context.Context, log *slog.Logger) {
	select {
	case err := <-w.errors:
		if err != nil {
			log.Warn("BESS report wakeups ended; using reconciliation", "error", err)
		}
	case <-ctx.Done():
	}
}

const (
	bufferArrivalEvent = "upf.buffer_arrival"
	gtpuReadyEvent     = "upf.gtpu_report_ready"
)

type reportEventSources struct{ buffer, errors, markers string }

type reportWatch struct {
	sources reportEventSources
	events  <-chan *pb.Event
	errors  <-chan error
}

type reportHints struct {
	actions               []uint32
	errors, markers, lost bool
}

func (h *reportHints) add(s reportEventSources, e *pb.Event) {
	source := e.GetSource()
	switch e.GetType() {
	case "bess.gap", "bess.events_lost":
		h.lost = true
	case bufferArrivalEvent:
		if source != "" && source == s.buffer {
			id, err := strconv.ParseUint(e.GetFields()["action_id"], 10, 32)
			if err == nil && id != 0 {
				h.actions = append(h.actions, uint32(id))
			}
		}
	case gtpuReadyEvent:
		h.errors = h.errors || source != "" && source == s.errors
		h.markers = h.markers || source != "" && source == s.markers
	}
}

// reportLoop serializes periodic usage, event-driven reports, and retries.
// Reconciliation remains necessary because a full worker ring reports its
// loss only when that worker posts successfully again (BESS D-211).
func reportLoop(ctx context.Context, sessions *session.Compiler, sender reportSender, every time.Duration,
	reports *reportStats, log *slog.Logger, watch reportWatch) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var reconcileTimer <-chan time.Time
	if watch.events != nil {
		// Live start and silent producer loss can both leave unread state.
		reconcile := time.NewTicker(max(time.Second, every))
		defer reconcile.Stop()
		reconcileTimer = reconcile.C
	}
	// A GTP-U drain walks every session and a loss reconcile walks every
	// buffering one, so event-triggered ones run at most once per gap each,
	// on clocks the periodic reconcile does not reset; a wakeup inside the gap
	// is owed to a one-shot timer. The datapath keeps coalescing until the
	// drain re-arms it.
	const gap = 100 * time.Millisecond
	var owedErrors, owedMarkers, owedReconcile bool
	var lastDrain, lastReconcile time.Time // event-triggered passes only
	var owed <-chan time.Time
	armOwed := func(now time.Time) {
		var at time.Time
		if owedErrors || owedMarkers {
			at = lastDrain.Add(gap)
		}
		if owedReconcile && (at.IsZero() || lastReconcile.Add(gap).Before(at)) {
			at = lastReconcile.Add(gap)
		}
		if owed == nil && !at.IsZero() {
			owed = time.After(at.Sub(now))
		}
	}
	var hints reportHints
	queue := newReportQueue()
	acknowledge := func(r session.Report, detail string, attrs ...any) {
		log.Info("usage report "+detail, append([]any{
			"seid", r.SEID, "cp_seid", r.CPSEID, "urr", r.URRID, "seqn", r.Seqn,
			"trigger", r.Trigger.String(), "packets", r.Up.Packets, "octets", r.Up.Octets,
			"down_packets", r.Down.Packets, "down_octets", r.Down.Octets}, attrs...)...)
	}
	for {
		usage, reconcile := false, false
		hints = reportHints{actions: hints.actions[:0]}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			usage = true
			reconcile = reconcileTimer == nil
		case <-reconcileTimer:
			reconcile = true
		case <-owed:
			owed = nil
		case e, ok := <-watch.events:
			if !ok {
				watch.events = nil
				watch.logEnd(ctx, log)
				reconcile = true
				break
			}
			hints.add(watch.sources, e)
		batch:
			for range 255 {
				select {
				case next, ok := <-watch.events:
					if !ok {
						watch.events = nil
						watch.logEnd(ctx, log)
						reconcile = true
						break batch
					}
					hints.add(watch.sources, next)
				default:
					break batch
				}
			}
			if hints.lost && !owedReconcile {
				log.Warn("BESS report wakeups lost; reconciling")
			}
		}
		now := time.Now()
		owedReconcile = owedReconcile || hints.lost
		owedErrors = owedErrors || hints.errors
		owedMarkers = owedMarkers || hints.markers
		eventReconcile := owedReconcile && !now.Before(lastReconcile.Add(gap))
		reconcile = reconcile || eventReconcile
		drainErrors, drainMarkers := reconcile, reconcile
		eventDrain := (owedErrors || owedMarkers) && !now.Before(lastDrain.Add(gap))
		if eventDrain {
			drainErrors, drainMarkers = drainErrors || owedErrors, drainMarkers || owedMarkers
		}
		if !usage && !reconcile && len(hints.actions) == 0 && !drainErrors && !drainMarkers {
			armOwed(now)
			continue
		}
		var decided []session.Report
		switch {
		case usage && reconcile:
			decided = sessions.EvaluateAll(ctx, now)
		case usage:
			// Owed drains stay owed: the timer below runs them next.
			decided = sessions.EvaluateUsage(ctx, now)
			drainErrors, drainMarkers, eventDrain = false, false, false
		case drainErrors || drainMarkers:
			decided = sessions.EvaluateReportWakeups(ctx, now, drainErrors, drainMarkers)
		}
		if reconcile {
			owedReconcile = false
			if eventReconcile {
				lastReconcile = now
			}
		}
		if drainErrors || drainMarkers {
			owedErrors, owedMarkers = owedErrors && !drainErrors, owedMarkers && !drainMarkers
			if eventDrain {
				lastDrain = now
			}
		}
		armOwed(now)
		for _, report := range decided {
			if refused := queue.add(report); refused != nil {
				// The usage stays owed: the decision goes back to the session
				// layer, or rides on the session's newest held report.
				if !sessions.Unreport(*refused) && !queue.absorb(*refused) {
					reports.dropped.Add(1)
				}
				log.Warn("usage report not queued: the SMF has not answered the ones before it",
					"seid", refused.SEID, "cp_seid", refused.CPSEID, "urr", refused.URRID,
					"seqn", refused.Seqn, "trigger", refused.Trigger.String(),
					"octets", refused.Up.Octets, "held", reportQueueDepth)
			}
		}
		var downlinks []session.Downlink
		if reconcile {
			downlinks = sessions.EvaluateDownlinks(ctx)
		} else if len(hints.actions) > 0 {
			downlinks = sessions.EvaluateDownlinkArrivals(ctx, hints.actions)
		}
		for _, d := range downlinks {
			answer, err := sendReport(ctx, sender, d.Peer, d.CPSEID, d.IEs()...)
			if err != nil || answer.Cause != ie.CauseRequestAccepted {
				reports.ddnFailed.Add(1)
				log.Warn("downlink data report not delivered", "seid", d.SEID, "cp_seid", d.CPSEID,
					"pdrs", d.PDRs, "cause", answer.Cause, "error", err)
				continue
			}
			sessions.ConfirmDownlinks(ctx, d.SEID, d.PDRs)
			// The SMF may answer a Downlink Data Report with an Update BAR
			// (5.2.4.1): it extends the holding of the flow the report named,
			// and the session layer applies it to the same model a modification
			// writes. Applied after the report is confirmed, so the episode the
			// numbers belong to is the one just taken.
			sessions.ApplyUpdateBAR(ctx, d.SEID, answer.UpdateBAR)
			reports.ddnSent.Add(1)
			log.Info("downlink data reported: the SMF has been told about packets being held",
				"seid", d.SEID, "cp_seid", d.CPSEID, "pdrs", d.PDRs)
		}

		// Send one head per session per pass; the retry deadline still applies
		// if more wakeups arrive before it.
		now = time.Now()
		var due []heldReport
		for _, seid := range queue.candidates(usage, decided) {
			if !sessions.Holds(seid) {
				// The session ended while these reports waited: the deletion's
				// termination report carried their usage (finding 20), so they
				// are not sent -- an SMF mid-release may take one and count the
				// usage twice, and one that is already gone answers cause 65.
				if held := queue.cancel(seid); held > 0 {
					reports.cancelled.Add(uint64(held))
					log.Info("usage reports cancelled: the session ended while they waited",
						"seid", seid, "reports", held)
				}
				continue
			}
			if r, ok := queue.head(seid); ok && !r.next.After(now) {
				due = append(due, r)
			}
		}
		for i, res := range sendReports(ctx, sender, due) {
			if !res.tried {
				continue
			}
			r := due[i]
			seid := r.report.SEID
			if res.err != nil {
				reports.held.Add(1)
				backoff := reportBackoff(r.attempts+1, every)
				queue.sent(seid, now, backoff)
				if backoffLogged(r.attempts + 1) {
					log.Warn("usage report not delivered: held and backed off",
						"seid", r.report.SEID, "cp_seid", r.report.CPSEID, "urr", r.report.URRID,
						"trigger", r.report.Trigger.String(), "octets", r.report.Up.Octets,
						"attempts", r.attempts+1, "retry_in", backoff, "error", res.err)
				}
				continue
			}
			answer := res.answer
			queue.done(seid)
			if answer.Cause != ie.CauseRequestAccepted {
				reports.refused.Add(1)
				// A refusal is the SMF's answer and is not sent again; the
				// usage it carried rides on the session's next held report.
				queue.absorb(r.report)
				log.Warn("usage report refused", "seid", r.report.SEID, "cp_seid", r.report.CPSEID,
					"urr", r.report.URRID, "trigger", r.report.Trigger.String(), "cause", answer.Cause)
			} else {
				reports.sent.Add(1)
				// The SMF has the usage this report carried: the URRs' base
				// for the termination report moves up to it (finding 20).
				sessions.ConfirmReport(ctx, r.report)
				acknowledge(r.report, "acknowledged", "attempts", r.attempts+1)
			}
			// An answer may carry an Update BAR whatever it reports (5.2.4.1's
			// named case is the Downlink Data Report, handled above); the
			// session layer owns whether it means anything for this session.
			sessions.ApplyUpdateBAR(ctx, r.report.SEID, answer.UpdateBAR)
			if r.report.Enforcing {
				log.Info("quota spent: the session's traffic is stopped",
					"seid", r.report.SEID, "urr", r.report.URRID)
			}
		}
	}
}

// reportResult is one due report's send: the SMF's answer, or the error that
// says none came. tried is false for a report the drain did not get to.
type reportResult struct {
	answer n4.ReportAnswer
	err    error
	tried  bool
}

// sendReports sends the tick's due reports: the first alone, and once the SMF
// has answered it the rest with up to reportWindow in flight. The first
// transport failure stops further sends -- each costs the n4 layer's whole
// retry budget, and this same tick carries the evaluation that opens windows
// and enforces quotas, so a CP function that has stopped answering must not
// hold it. What is not sent keeps its place (and its backoff).
func sendReports(ctx context.Context, sender reportSender, due []heldReport) []reportResult {
	out := make([]reportResult, len(due))
	send := func(i int) bool {
		// The report is addressed to the CP function, and the header's SEID
		// is the identity the *receiver* looks the session up with: the CP
		// F-SEID, not ours (TS 29.244 7.2.2.4.2).
		r := due[i].report
		answer, err := sendReport(ctx, sender, r.Peer, r.CPSEID, r.IEs()...)
		out[i] = reportResult{answer: answer, err: err, tried: true}
		return err == nil
	}
	if len(due) == 0 || !send(0) {
		return out
	}
	var failed atomic.Bool
	var wg sync.WaitGroup
	window := make(chan struct{}, reportWindow)
	for i := 1; i < len(due) && !failed.Load(); i++ {
		window <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !send(i) {
				failed.Store(true)
			}
			<-window
		}()
	}
	wg.Wait()
	return out
}

// sessionUPFunctionFeatures advertises only the optional features the session
// layer behind this connection implements. FTUP and MNOP follow the session
// layer; UEIP and MPAS require a configured address pool because MPAS point 9
// (TS 29.244 5.22.3) requires UP allocation; EMPU follows the routed End
// Marker ports.
func sessionUPFunctionFeatures(graph session.Config) [4]uint8 {
	var features [4]uint8
	features[0] = n4.FTUP
	features[2] |= n4.MNOP
	if graph.Instances != nil {
		for _, ifc := range graph.Instances.Interfaces() {
			if len(ifc.Pool) != 0 {
				features[2] |= n4.UEIP
				features[3] |= n4.MPAS
				break
			}
		}
	}
	if hasEndMarker(graph) {
		features[1] |= n4.EMPU
	}
	return features
}

// graphArgs is what graphConfig adds to the graph's binding from the flags:
// what the graph cannot know.
type graphArgs struct {
	fteidAddresses       entryList
	maxPDRs, maxRecords  uint32
	n6NextHop, n3NextHop uint32
	accessNextHop        uint32
	instances            string
}

// graphConfig is the deployed dataplane's shape: the applied graph's binding
// (session.ConfigFromGraph), with the flags' additions (withFlags).
func graphConfig(g bess.Graph, a graphArgs) (session.Config, session.Binding, error) {
	cfg, b, err := session.ConfigFromGraph(g)
	if err != nil {
		return session.Config{}, session.Binding{}, err
	}
	cfg, err = withFlags(cfg, b, a)
	return cfg, b, err
}

// withFlags adds to a bound config what the graph cannot know: the F-TEID
// endpoints, the network instances, the next hops and the per-session limits.
func withFlags(cfg session.Config, b session.Binding, a graphArgs) (session.Config, error) {
	fteidEndpoints, err := parseFTEIDAddresses(a.fteidAddresses, a.instances != "")
	if err != nil {
		return session.Config{}, fmt.Errorf("-fteid-address: %w", err)
	}
	if len(fteidEndpoints) == 0 {
		return session.Config{}, fmt.Errorf("-fteid-address: at least one local GTP-U endpoint is required with -bess")
	}
	hasN3 := false
	for _, endpoint := range fteidEndpoints {
		hasN3 = hasN3 || endpoint.ReferencePoint == "n3"
		// Once the graph has routed End Marker ports, every endpoint's
		// transport domain needs one: a marker or an Echo Request toward a
		// peer of that endpoint leaves through it.
		if cfg.EndMarker != "" && !slices.Contains(b.MarkerDomains, endpoint.TransportRouteDomain) {
			return session.Config{}, fmt.Errorf(
				"-fteid-address: endpoint %d is in transport route domain %d, and the graph's cp_marker* ports serve only %v",
				endpoint.ID, endpoint.TransportRouteDomain, b.MarkerDomains)
		}
	}
	if !hasN3 {
		return session.Config{}, fmt.Errorf("-fteid-address: an N3 endpoint is required")
	}
	if a.instances != "" {
		if cfg.Instances, err = parseInstances(a.instances, b.MaxDomains, cfg.RouteMode); err != nil {
			return session.Config{}, fmt.Errorf("-instances: %w", err)
		}
	}
	for _, endpoint := range fteidEndpoints {
		if endpoint.Instance == "" {
			continue
		}
		if cfg.Instances == nil {
			return session.Config{}, fmt.Errorf("-fteid-address: endpoint %d names instance %q without -instances",
				endpoint.ID, endpoint.Instance)
		}
		if _, ok := cfg.Instances.Lookup(endpoint.Instance); !ok {
			return session.Config{}, fmt.Errorf("-fteid-address: endpoint %d names unknown instance %q",
				endpoint.ID, endpoint.Instance)
		}
	}
	cfg.FTEIDEndpoints = fteidEndpoints
	// A session's records are the peer's count, not the graph's capacity: the
	// compiler refuses a request that would grow past them (UG-R10).
	cfg.MaxPDRs, cfg.MaxRecords = a.maxPDRs, a.maxRecords
	cfg.Up.NextHop, cfg.Down.NextHop = a.n6NextHop, a.n3NextHop
	// Where a forward whose FAR names Destination Interface Access leaves by,
	// whichever direction the PDR is on: a downlink forward's encap, and the
	// indirect-forwarding tunnel an uplink forward leaves through (8.2.2 NOTE
	// 2). 0 leaves it to the downlink direction's own hop.
	cfg.AccessNextHop = a.accessNextHop
	return cfg, nil
}
