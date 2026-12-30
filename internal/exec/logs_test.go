package exec_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	logstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/smithy-go"
)

// logPage is one answer from CloudWatch Logs. An empty token means it is the
// last page.
func logPage(token string, messages ...string) *cloudwatchlogs.FilterLogEventsOutput {
	page := &cloudwatchlogs.FilterLogEventsOutput{}
	if token != "" {
		page.NextToken = aws.String(token)
	}
	for _, message := range messages {
		page.Events = append(page.Events, logstypes.FilteredLogEvent{
			Message: aws.String(message), LogStreamName: aws.String("web"), Timestamp: aws.Int64(now.UnixMilli()),
		})
	}
	return page
}

func logEvents(messages ...string) string {
	events := make([]string, 0, len(messages))
	for _, message := range messages {
		events = append(events, fmt.Sprintf(`{"message":%q,"stream":"web","timestamp":"2026-03-02T09:30:00Z"}`, message))
	}
	return "[" + strings.Join(events, ",") + "]"
}

func TestLogsTailAction(t *testing.T) {
	// One request per page, the first without a token. Every request asks for
	// the newest events first.
	requests := func(limit int32, lookback time.Duration, tokens ...string) []any {
		calls := []any{}
		for _, token := range append([]string{""}, tokens...) {
			input := &cloudwatchlogs.FilterLogEventsInput{
				LogGroupName: aws.String("/shop"), Limit: aws.Int32(limit), StartTime: aws.Int64(now.Add(-lookback).UnixMilli()),
				StartFromHead: aws.Bool(false),
			}
			if token != "" {
				input.NextToken = aws.String(token)
			}
			calls = append(calls, input)
		}
		return calls
	}
	// Ten pages of one event, then the token for an eleventh.
	tenPages, tenMessages, nineTokens := []any{}, []string{}, []string{}
	for i := 1; i <= 10; i++ {
		tenPages = append(tenPages, logPage(fmt.Sprintf("page-%d", i+1), fmt.Sprintf("event %d", i)))
		tenMessages = append(tenMessages, fmt.Sprintf("event %d", i))
		if i > 1 {
			nineTokens = append(nineTokens, fmt.Sprintf("page-%d", i))
		}
	}
	tenPagesThenDone := append(append([]any{}, tenPages[:9]...), logPage("", "event 10"))

	cases := []actionCase{
		{
			name: "logs.tail returns the newest events first", args: `{"log_group":"/shop"}`,
			answers:   map[string]any{"FilterLogEvents": logPage("", "newest", "older")},
			wantCalls: requests(100, 15*time.Minute),
			want:      `{"events":` + logEvents("newest", "older") + `}`,
		},
		{
			name: "logs.tail reads on after an empty page", args: `{"log_group":"/shop","limit":5,"lookback_minutes":60}`,
			answers:   map[string]any{"FilterLogEvents": []any{logPage("page-2"), logPage("", "a")}},
			wantCalls: requests(5, time.Hour, "page-2"),
			want:      `{"events":` + logEvents("a") + `}`,
		},
		{
			name: "logs.tail stops at the limit, though more events remain", args: `{"log_group":"/shop","limit":3}`,
			answers:   map[string]any{"FilterLogEvents": []any{logPage("page-2", "a", "b"), logPage("page-3", "c", "d")}},
			wantCalls: requests(3, 15*time.Minute, "page-2"),
			want:      `{"events":` + logEvents("a", "b", "c") + `}`,
		},
		{
			name: "logs.tail stops after 10 pages and says so", args: `{"log_group":"/shop"}`,
			answers:   map[string]any{"FilterLogEvents": tenPages},
			wantCalls: requests(100, 15*time.Minute, nineTokens...),
			want:      `{"events":` + logEvents(tenMessages...) + `,"stopped_early":true}`,
		},
		{
			name: "logs.tail with exactly 10 pages is complete", args: `{"log_group":"/shop"}`,
			answers:   map[string]any{"FilterLogEvents": tenPagesThenDone},
			wantCalls: requests(100, 15*time.Minute, nineTokens...),
			want:      `{"events":` + logEvents(tenMessages...) + `}`,
		},
	}
	for i := range cases {
		cases[i].operation = "logs.FilterLogEvents"
	}
	runActionCases(t, cases)
}

func TestLogsTailFailsWhenALaterPageIsRefused(t *testing.T) {
	refusal := &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}
	fake := &fakeAWS{answers: map[string]any{"FilterLogEvents": []any{logPage("page-2", "a"), refusal}}}
	result, err := execute(fake, "logs.FilterLogEvents", `{"log_group":"/shop"}`)
	if !errors.Is(err, refusal) {
		t.Fatalf("error = %v, want the refusal from AWS", err)
	}
	if result.Output != nil {
		t.Errorf("output = %s, want none", result.Output)
	}
}
