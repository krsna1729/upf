// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/steer"
)

// TestGraphBindings runs in ci/graph-bindings.sh against an empty daemon. The
// manifest arguments are decoded with its real schema; applied-resource
// capacities are checked by the lanes that apply graphs and run upfd.
func TestGraphBindings(t *testing.T) {
	dir := os.Getenv("UPF_GRAPH_BINDINGS_DIR")
	if dir == "" {
		t.Skip("run ci/graph-bindings.sh for the rendered graphs and daemon schema")
	}
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Fatal("UPF_BESS_TARGET is required with UPF_GRAPH_BINDINGS_DIR")
	}

	const markerBase = "/tmp/upf-end-marker.sock"
	const graph = "atsss cnt_dl cnt_ul decap0 enc mt_dl mt_ul pdr_dl pdr_ul rt"
	const rates = graph + " pr_dl pr_ul"
	const errorsAndMarkers = rates + " track_errors=echo_err track_end_markers=echo_err"
	const production = rates + " track_errors=echo0 track_end_markers=echo0 track_echo_responses=echo0"
	const layout = graph + " track_end_markers=echo0"
	// A bare role names itself; role=module specifies a different module.
	// Unlisted roles must be absent. Nonzero domains means destination routing.
	wants := map[string]struct {
		target  TargetKind
		roles   string
		markers int
		domains uint32
		bufGate uint32
	}{
		"appliance":                       {TargetAppliance, "appliance=upf packet_rates=upf track_echo_responses=upf", 2, 0, 0},
		"buffer-path":                     {TargetGraph, graph + " buf cnt_buf", 1, 0, 1},
		"iface-path":                      {TargetGraph, graph + " track_end_markers=echo_em", 0, 0, 0},
		"interop-appliance":               {TargetAppliance, "appliance=upf packet_rates=upf track_echo_responses=upf", 2, 0, 0},
		"interop-graph":                   {TargetGraph, production, 2, 0, 0},
		"path-echo":                       {TargetGraph, errorsAndMarkers + " track_echo_responses=echo_err", 1, 0, 0},
		"path-echo-appliance":             {TargetAppliance, "appliance=upf packet_rates=upf track_echo_responses=upf", 1, 0, 0},
		"path-echo-session-major":         {TargetSessionMajor, "appliance=upf packet_rates=upf track_echo_responses=upf", 1, 0, 0},
		"relay-tap":                       {TargetGraph, errorsAndMarkers, 1, 0, 0},
		"route-path":                      {TargetGraph, errorsAndMarkers, 1, 1, 0},
		"route-path-appliance":            {TargetAppliance, "appliance=upf packet_rates=upf", 1, 1, 0},
		"route-path-session-major":        {TargetSessionMajor, "appliance=upf packet_rates=upf", 1, 1, 0},
		"session-instances":               {TargetGraph, graph, 0, 0, 0},
		"session-instances-appliance":     {TargetAppliance, "appliance=upf packet_rates=upf", 0, 0, 0},
		"session-instances-session-major": {TargetSessionMajor, "appliance=upf packet_rates=upf", 0, 0, 0},
		"session-live":                    {TargetGraph, rates, 0, 0, 0},
		"session-major":                   {TargetSessionMajor, "appliance=upf packet_rates=upf track_echo_responses=upf", 2, 0, 0},
		"session-path":                    {TargetGraph, errorsAndMarkers, 1, 0, 0},
		"session-path-appliance":          {TargetAppliance, "appliance=upf packet_rates=upf", 1, 0, 0},
		"session-path-session-major":      {TargetSessionMajor, "appliance=upf packet_rates=upf", 1, 0, 0},
		"subscriber-ipv6-appliance":       {TargetAppliance, "appliance=upf packet_rates=upf", 1, 0, 0},
		"subscriber-ipv6-graph":           {TargetGraph, errorsAndMarkers, 1, 0, 0},
		"subscriber-ipv6-session-major":   {TargetSessionMajor, "appliance=upf packet_rates=upf", 1, 0, 0},
		"upf":                             {TargetGraph, production, 2, 0, 0},
		"upf-steer":                       {TargetGraph, production, 2, 0, 0},
		"veth-port":                       {TargetGraph, graph, 0, 0, 0},
		"veth-transport":                  {TargetGraph, graph, 1, 0, 0},
		"vethlayout-four-fanin":           {TargetGraph, layout, 0, 0, 0},
		"vethlayout-one-hybrid":           {TargetGraph, layout, 0, 0, 0},
		"vethlayout-one-mac":              {TargetGraph, layout, 0, 0, 0},
		"vethlayout-one-vlan":             {TargetGraph, layout, 0, 0, 0},
		"vethlayout-three-direct":         {TargetGraph, layout, 0, 0, 0},
		"vethlayout-three-vif":            {TargetGraph, layout, 0, 0, 0},
		"vethlayout-two-n3n6-n9":          {TargetGraph, layout, 0, 0, 0},
		"vethlayout-two-n3n9-n6":          {TargetGraph, layout, 0, 0, 0},
		"vethlayout-two-n6n9-n3":          {TargetGraph, layout, 0, 0, 0},
	}
	client, err := bess.Dial(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		want, ok := wants[name]
		if !ok {
			t.Errorf("%s: no expected binding", name)
			continue
		}
		delete(wants, name)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := client.GraphFromJSON(t.Context(), data)
			if err != nil {
				t.Fatal(err)
			}
			cfg, binding, err := ConfigFromGraph(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if binding.Target != want.target {
				t.Errorf("target = %s, want %s", binding.Target, want.target)
			}
			if name == "upf-steer" {
				key, err := base64.StdEncoding.DecodeString("bVpW2iVbDsJBZyU9Q6OPsNDKK8uuezC0d8sto4Aw8gxqQrc7vqwB+g==")
				if err != nil {
					t.Fatal(err)
				}
				workerOf := make([]uint16, 128)
				for i := 64; i < len(workerOf); i++ {
					workerOf[i] = 1
				}
				s := &Steer{
					Hash:     steer.Hash{Key: key, IndexBits: 7, V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, TEIDOffset: 8},
					Workers:  []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}},
					WorkerOf: workerOf,
				}
				if err := ValidateSteerGraph(manifest, s); err != nil {
					t.Fatalf("the shipped upf-steer manifest failed steering validation: %v", err)
				}
			}
			roles := strings.Fields(want.roles)
			var got []string
			for _, role := range binding.Roles {
				if role.Module == "" {
					continue
				}
				if role.Role == role.Module {
					got = append(got, role.Role)
				} else {
					got = append(got, role.Role+"="+role.Module)
				}
			}
			markers := []uint32{1, 2}[:want.markers]
			if want.markers > 0 {
				roles = append(roles, "cp_marker="+markerBase+".*")
			}
			slices.Sort(got)
			slices.Sort(roles)
			if !slices.Equal(got, roles) {
				t.Errorf("roles = %v, want %v", got, roles)
			}
			if !slices.Equal(binding.MarkerDomains, markers) {
				t.Errorf("marker domains = %v, want %v", binding.MarkerDomains, markers)
			}
			maxDomains := want.domains
			if maxDomains == 0 {
				maxDomains = routing.MaxDomains
			}
			if binding.MaxDomains != maxDomains || (cfg.RouteMode == RouteByDestination) != (want.domains > 0) {
				t.Errorf("route mode = %v, max domains = %d; want destination = %t, max domains = %d",
					cfg.RouteMode, binding.MaxDomains, want.domains > 0, maxDomains)
			}
			if want.bufGate != 0 && (cfg.Buffering == nil || cfg.Buffering.Gate != want.bufGate) {
				t.Errorf("buffering = %+v, want gate %d", cfg.Buffering, want.bufGate)
			}
		})
	}
	for name := range wants {
		t.Errorf("%s: graph was not rendered", name)
	}
}
