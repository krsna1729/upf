module github.com/krsna1729/upf

go 1.27.2

// The BESS Go SDK is a nested module of the fork:
//
//	github.com/krsna1729/bess/sdk/go
//
// It is required below at the commit .github/bess.sha pins, resolved from the
// public repository, so a plain build works with no workspace at all
// (GOWORK=off). Two ways to build against a local checkout instead:
//
//	go.work                              (untracked, machine-local: overrides go.mod)
//	replace ... => ${BESS_SRC}/sdk/go    (ci/build-bess.sh writes go.mod.work)
//
// The fork's docs/control-sdk.md has the details.

require (
	github.com/krsna1729/bess/sdk/go v1.2.1-0.20270101154800-6b5a13cf7f4d
	github.com/wmnsk/go-pfcp v0.0.24
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
)

// go-pfcp carries every IE parser on the N4 path. The fork is upstream main
// (typed IE types, readable names) plus the open IE parser fixes for #142 and
// #145, bounded IE nesting, a lock-free grouped lookup, and each level of IEs
// parsed into two blocks. A malformed PFD Contents, SDF Filter or neighbour IE
// is refused rather than panicking the daemon. It keeps the upstream module
// path, hence the replace form.
replace github.com/wmnsk/go-pfcp => github.com/krsna1729/go-pfcp v0.0.25-upf.5
