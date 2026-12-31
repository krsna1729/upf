// SPDX-License-Identifier: BSD-3-Clause

package routetarget

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/bess"
)

// TestLiveCapacitiesMatchTheDaemon pins the adapter's copy of InitSlow's
// defaults to what the running appliance states for its tables.
// ci/route-bridge.sh sets UPF_BESS_TARGET and UPF_ROUTE_TARGET=module,side.
func TestLiveCapacitiesMatchTheDaemon(t *testing.T) {
	addr, spec := os.Getenv("UPF_BESS_TARGET"), os.Getenv("UPF_ROUTE_TARGET")
	if addr == "" || spec == "" {
		t.Skip("set UPF_BESS_TARGET and UPF_ROUTE_TARGET (ci/route-bridge.sh does)")
	}
	module, side, _ := strings.Cut(spec, ",")
	ctx := context.Background()
	c, err := bess.Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tgt, err := Discover(ctx, c.SDK(), module, Side(side))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.SDK().ResourceStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	caps := tgt.Capabilities
	want := map[string]uint64{
		module + "/" + caps.Prefix + "next_hops": uint64(caps.MaxNextHops),
		module + "/" + caps.Prefix + "neighbors": uint64(caps.MaxNeighbors),
	}
	if caps.MaxGroups != 0 {
		want[module+"/"+caps.Prefix+"groups"] = uint64(caps.MaxGroups)
	}
	for _, r := range st.GetResources() {
		w, ok := want[r.GetName()]
		if !ok {
			continue
		}
		delete(want, r.GetName())
		if !r.GetHasCapacity() {
			t.Logf("%s states no capacity; the adapter says %d", r.GetName(), w)
			continue
		}
		if r.GetCapacity() != w {
			t.Errorf("%s: the daemon states %d entries, the adapter %d", r.GetName(), r.GetCapacity(), w)
		}
	}
	if len(want) != 0 {
		t.Errorf("the daemon has no %v", want)
	}
}
