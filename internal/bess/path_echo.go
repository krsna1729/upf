// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// EchoResponse records one validated GTP-U Echo Response on its ingress
// endpoint. Received is the datapath's receive time, not the RPC return time.
type EchoResponse struct {
	EndpointID uint32
	Sequence   uint16
	Local      netip.Addr
	Remote     netip.Addr
	Received   time.Time
}

// DrainEchoResponses consumes the response ring once. One upfd monitor owns
// it. bessd and upfd share Linux CLOCK_MONOTONIC on the injection host.
func (c *Client) DrainEchoResponses(ctx context.Context, module string) ([]EchoResponse, uint64, error) {
	arg, err := c.Message("upf.pb.GtpuResponderCommandDrainEchoResponsesArg", nil)
	if err != nil {
		return nil, 0, err
	}
	result, err := c.sdk.InvokeAction(ctx, module, "drain_echo_responses", arg)
	if err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_echo_responses: %w", module, err)
	}
	response, err := c.Message("upf.pb.GtpuResponderCommandDrainEchoResponsesResponse", nil)
	if err != nil {
		return nil, 0, err
	}
	if err := result.UnmarshalTo(response); err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_echo_responses answered %s: %w", module, result.GetTypeUrl(), err)
	}
	m := response.ProtoReflect()
	list := m.Get(m.Descriptor().Fields().ByName("responses")).List()
	dropped := uintField(m, "dropped")
	if list.Len() == 0 {
		return nil, dropped, nil
	}
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		return nil, 0, err
	}
	now, mono := time.Now(), uint64(clock.Nano())
	out := make([]EchoResponse, 0, list.Len())
	fields := list.Get(0).Message().Descriptor().Fields()
	localField, remoteField := fields.ByName("local_address"), fields.ByName("remote_address")
	for i := range list.Len() {
		e := list.Get(i).Message()
		local, localOK := netip.AddrFromSlice(e.Get(localField).Bytes())
		remote, remoteOK := netip.AddrFromSlice(e.Get(remoteField).Bytes())
		when, seq := uintField(e, "received_ns"), uintField(e, "sequence")
		endpoint := uintField(e, "endpoint_id")
		if !localOK || !remoteOK || local.Is4() != remote.Is4() || local.Is4In6() || remote.Is4In6() ||
			when == 0 || when > mono || endpoint == 0 || seq > 0xffff {
			return nil, 0, fmt.Errorf("bess: %s returned an invalid Echo Response event", module)
		}
		out = append(out, EchoResponse{EndpointID: uint32(endpoint), Sequence: uint16(seq),
			Local: local, Remote: remote, Received: now.Add(-time.Duration(mono - when))})
	}
	return out, dropped, nil
}
