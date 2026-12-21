package v1

import (
	"context"
	"io"
	"time"

	"vpnguard/contracts/rpc"
)

// ServePipe handles one session on private pipes inherited from the host.
// The host authenticates the package and enforces the outer deadline by
// terminating the child. No listener or shared endpoint is opened.
func (session *Session) ServePipe(in io.Reader, out io.Writer, version string) error {
	var view projection
	for {
		call, err := rpc.ReadFrame[rpc.Invocation](in)
		if err != nil {
			return err
		}
		reply := rpc.Receipt{Call: call, Version: version}
		ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, call.DeadlineUnixNano))
		if err = call.ValidatePayload(); err == nil {
			switch call.Method {
			case rpc.PolicyEvent, rpc.PolicySnapshot:
				reply.Ack, err = session.receive(ctx, call, &view)
			case rpc.Start:
				reply.Ready, err = session.Start(ctx, call.Request)
			case rpc.Health:
				reply.Ready, err = session.Health(ctx, call.Request)
			case rpc.Stop:
				err = session.Stop(ctx, call.Request)
			default:
				err = rpc.Incompatible
			}
		}
		cancel()
		switch e := err.(type) {
		case nil:
		case rpc.Code:
			reply.Error = e
		default:
			if err == context.DeadlineExceeded {
				reply.Error = rpc.Timeout
			} else {
				reply.Error = rpc.Unavailable
			}
		}
		if err := rpc.WriteFrame(out, reply); err != nil {
			return err
		}
		if call.Method == rpc.Stop && reply.Error == "" {
			return nil
		}
	}
}
