package invoke

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/mm-camelcase/agentgate/internal/core"
)

// sessions is the state every identity view of one Service shares.
type sessions struct {
	mu             sync.Mutex
	entropy        io.Reader
	sessionOpened  map[string]time.Time
	sessionLimiter map[string]*rateCounter
	sessionDenials map[string]int
}

type rateCounter struct {
	window time.Time
	count  int
}

func (s *Service) NewSessionID() (string, error) {
	return s.newULID()
}

func (s *Service) OpenSession(ctx context.Context, sessionID, platform string) error {
	if sessionID == "" {
		return errors.New("open session: session_id is required")
	}
	openedAt := s.clock.Now().UTC()
	s.mu.Lock()
	s.sessionOpened[sessionID] = openedAt
	s.mu.Unlock()

	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_OPENED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   s.identity.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": s.identity.AgentID,
			"user_id":  s.identity.UserID,
			"platform": platform,
		},
	})
	return err
}

func (s *Service) CloseSession(ctx context.Context, sessionID, platform string) error {
	s.mu.Lock()
	delete(s.sessionOpened, sessionID)
	delete(s.sessionDenials, sessionID)
	for key := range s.sessionLimiter {
		if strings.HasPrefix(key, sessionID+":") {
			delete(s.sessionLimiter, key)
		}
	}
	s.mu.Unlock()

	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_CLOSED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   s.identity.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": s.identity.AgentID,
			"user_id":  s.identity.UserID,
			"platform": platform,
		},
	})
	return err
}

func (s *Service) allowRate(sessionID string, tool core.ToolDef) bool {
	limit := tool.Constraints.RatePerSessionPerMin
	if limit <= 0 {
		limit = 60
	}
	now := s.clock.Now().UTC().Truncate(time.Minute)
	key := sessionID + ":" + tool.Tool

	s.mu.Lock()
	defer s.mu.Unlock()

	counter := s.sessionLimiter[key]
	if counter == nil || !counter.window.Equal(now) {
		counter = &rateCounter{window: now}
		s.sessionLimiter[key] = counter
	}
	if counter.count >= limit {
		return false
	}
	counter.count++
	return true
}

func (s *Service) newULID() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := ulid.New(ulid.Timestamp(s.clock.Now()), s.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}
