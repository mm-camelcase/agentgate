package audit

import "github.com/mm-camelcase/agentgate/internal/core"

const (
	VerifyReasonEventHashMismatch = "event_hash mismatch"
	VerifyReasonPayloadMismatch   = "payload_digest mismatch"
	VerifyReasonPrevHashMismatch  = "prev_hash mismatch"
	VerifyReasonSeqGap            = "seq gap"
)

type VerifyResult struct {
	OK        bool
	Count     int
	Head      string
	BrokenSeq int64
	Reason    string
}

func VerifySequence(events []core.AuditEvent, startSeq int64, prevHash string) VerifyResult {
	if startSeq < 1 {
		startSeq = 1
	}
	if prevHash == "" {
		prevHash = GenesisHash
	}

	expectedSeq := startSeq
	head := prevHash
	for _, event := range events {
		if event.Seq != expectedSeq {
			return VerifyResult{
				OK:        false,
				Count:     int(expectedSeq - startSeq),
				Head:      head,
				BrokenSeq: event.Seq,
				Reason:    VerifyReasonSeqGap,
			}
		}

		payloadDigest, err := PayloadDigest(event.Payload)
		if err != nil || payloadDigest != event.PayloadDigest {
			return broken(event, expectedSeq, startSeq, head, VerifyReasonPayloadMismatch)
		}
		if event.PrevHash != head {
			return broken(event, expectedSeq, startSeq, head, VerifyReasonPrevHashMismatch)
		}
		eventHash, err := EventHash(head, event)
		if err != nil || eventHash != event.EventHash {
			return broken(event, expectedSeq, startSeq, head, VerifyReasonEventHashMismatch)
		}

		head = event.EventHash
		expectedSeq++
	}

	return VerifyResult{
		OK:    true,
		Count: int(expectedSeq - startSeq),
		Head:  head,
	}
}

func broken(event core.AuditEvent, expectedSeq, startSeq int64, head, reason string) VerifyResult {
	return VerifyResult{
		OK:        false,
		Count:     int(expectedSeq - startSeq),
		Head:      head,
		BrokenSeq: event.Seq,
		Reason:    reason,
	}
}
