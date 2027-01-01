// SPDX-License-Identifier: BSD-3-Clause

package scenario

import "github.com/wmnsk/go-pfcp/ie"

// The sessions of Transport; ci/all-modes.py matches these values.
const (
	SEID14 = 0x410e
	SEID15 = 0x410f
	SEID16 = 0x4110

	UE14 = "10.45.0.14"
	UE16 = "10.45.0.16"

	UpTEID14   = 0x11223354
	UpTEID15   = 0x11223355
	CoreTEID15 = 0x11223356
	UpTEID16   = 0x11223357

	DLTEID14  = 0x55667792
	PSATEID15 = 0x55667793
	DLTEID15  = 0x55667794
	// S16's two accesses, 3GPP and non-3GPP.
	DLTEID16      = 0x55667795
	StandbyTEID16 = 0x55667796
	standbyFAR16  = 9
	steeringMAR16 = 1
)

// The access health records a session graph's MARs read (<module>/health).
const (
	HealthTGPP    = 1
	HealthNonTGPP = 2
)

// Transport is the modes' sessions whose outer side differs: Mode 1 to an IPv6
// gNB (S14), Mode 4 between IPv6 UPFs (S15), and a downlink steered by a MAR,
// its 3GPP access active and its non-3GPP one on standby (S16; TS 29.244 7.5.2.8).
func Transport(p Peers) []Session {
	return []Session{{
		Name: "S14: PSA with an IPv6 N3 tunnel", Instance: "internet", SEID: SEID14,
		Up: PDR{SrcIfc: ie.SrcInterfaceAccess, UE: UE14, SDF: Port53Query, TEID: UpTEID14, V6: true,
			FAR: Forward(ie.DstInterfaceCore)},
		Down: PDR{SrcIfc: ie.SrcInterfaceCore, UE: UE14, SDF: Port53,
			FAR: Forward(ie.DstInterfaceAccess, Tunnel(DLTEID14, p.GNBv6))},
	}, {
		Name: "S15: I-UPF relaying N9 to N9 over IPv6", Instance: "internet", SEID: SEID15,
		Up: PDR{SrcIfc: ie.SrcInterfaceAccess, TEID: UpTEID15, V6: true, Type: ie.TGPPInterfaceTypeN9,
			FAR: Forward(ie.DstInterfaceCore, Tunnel(PSATEID15, p.UPFv6))},
		Down: PDR{SrcIfc: ie.SrcInterfaceCore, TEID: CoreTEID15, V6: true,
			FAR: Forward(ie.DstInterfaceAccess, Tunnel(DLTEID15, p.UPFv6),
				ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN9))},
	}, {
		Name: "S16: PSA steering downlink between two accesses", Instance: "internet", SEID: SEID16,
		Up: PDR{SrcIfc: ie.SrcInterfaceAccess, UE: UE16, SDF: Port53Query, TEID: UpTEID16,
			FAR: Forward(ie.DstInterfaceCore)},
		Down: PDR{SrcIfc: ie.SrcInterfaceCore, UE: UE16, SDF: Port53, MAR: steeringMAR16,
			FAR: Forward(ie.DstInterfaceAccess, Tunnel(DLTEID16, p.GNB))},
		Extra: []*ie.IE{
			ie.NewCreateFAR(append([]*ie.IE{ie.NewFARID(standbyFAR16)},
				Forward(ie.DstInterfaceAccess, Tunnel(StandbyTEID16, p.GNB2))...)...),
			ie.NewCreateMAR(ie.NewMARID(steeringMAR16),
				ie.NewSteeringFunctionality(ie.SteeringFunctionalityATSSSLL),
				ie.NewSteeringMode(ie.SteeringModeActiveStandby),
				ie.NewTGPPAccessForwardingActionInformation(ie.NewFARID(2), ie.NewPriority(ie.PriorityActive)),
				ie.NewNonTGPPAccessForwardingActionInformation(ie.NewFARID(standbyFAR16), ie.NewPriority(ie.PriorityStandby))),
		},
	}}
}
