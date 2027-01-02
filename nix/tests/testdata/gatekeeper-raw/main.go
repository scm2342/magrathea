// The false client of the VM test gatekeeper (plan 79 §6 item 2): one batch of verdicts as it is, without the rules of
// magrathea gatekeeper (a time that rises, the check of the results). It sends a batch with an old time, a batch with a
// false signature, and the same batch two times. Its output has one line for each send:
//
//	<device>=<result>
//	refused <code>: <error> (state time <ms>)
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

func main() {
	log.SetFlags(0)
	tokenFile := flag.String("token-file", "", "the token MGK1:…")
	device := flag.String("device", "", "the ID of the device")
	state := flag.String("state", "restrict", "restrict or ok")
	age := flag.Duration("age", 0, "the time of the batch is this long before now")
	falseSignature := flag.Bool("false-signature", false, "another key signs the batch (the request has the key of the token)")
	sends := flag.Int("sends", 1, "send the same batch this many times")
	flag.Parse()

	text, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	tok, err := admin.ParseGatekeeperToken(string(text))
	if err != nil {
		log.Fatal(err)
	}
	signer := sign.NewEd25519Signer(ed25519.NewKeyFromSeed(tok.GetSeed()))
	batchSigner := signer
	if *falseSignature {
		batchSigner = sign.NewEd25519Signer(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	}
	batch, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, &signv1.GatekeeperVerdictBatch{Version: 1,
		NetworkId: tok.GetNetworkId(), GatekeeperId: tok.GetGatekeeperId(), TimeMs: time.Now().Add(-*age).UnixMilli(),
		Verdicts: []*signv1.GatekeeperVerdict{{DeviceId: *device, State: *state, Reason: "raw"}}}, batchSigner)
	if err != nil {
		log.Fatal(err)
	}
	t := tok.GetTargets()[0]
	c := apiv1connect.NewGatekeeperServiceClient(apiclient.New(t.GetPins(), signer, t.GetNodeId()), t.GetBase())
	for range *sends {
		r, err := c.SetVerdicts(context.Background(), connect.NewRequest(&apiv1.SetVerdictsRequest{Batch: batch}))
		if err != nil {
			stateTime := "-"
			var ce *connect.Error
			if errors.As(err, &ce) && ce.Meta().Get(machine.StateTimeHeader) != "" {
				stateTime = ce.Meta().Get(machine.StateTimeHeader)
			}
			fmt.Printf("refused %v (state time %s)\n", err, stateTime)
			continue
		}
		for _, v := range r.Msg.GetResults() {
			fmt.Printf("%s=%s\n", v.GetDeviceId(), v.GetResult())
		}
	}
}
