package mcp

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type Session struct {
	inner *sdk.ServerSession
	close func(context.Context) error
}

func (s *Session) Close(ctx context.Context) error {
	return s.close(ctx)
}

// Wait returns when the session has ended. A client that disconnects cleanly is
// a normal end, not an error.
func (s *Session) Wait(ctx context.Context) error {
	err := s.inner.Wait()
	if isLateWrite(err) {
		err = nil
	}
	if recordErr := s.close(ctx); recordErr != nil && err == nil {
		err = recordErr
	}
	return err
}

// codeServerClosing is the SDK's ErrServerClosing, which it does not export.
const codeServerClosing = -32004

// isLateWrite reports whether the SDK refused a response or notification
// because the client had already gone. The SDK returns a real read failure
// ahead of this one, so on its own it means the read side ended cleanly.
func isLateWrite(err error) bool {
	return errors.Is(err, &jsonrpc.Error{Code: codeServerClosing})
}

func (s *Session) ID() string {
	return s.inner.ID()
}

type sessionTransport struct {
	delegate  sdk.Transport
	sessionID string
}

func (t *sessionTransport) Connect(ctx context.Context) (sdk.Connection, error) {
	conn, err := t.delegate.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &sessionConnection{Connection: conn, sessionID: t.sessionID}, nil
}

type sessionConnection struct {
	sdk.Connection
	sessionID string
}

func (c *sessionConnection) SessionID() string {
	return c.sessionID
}
