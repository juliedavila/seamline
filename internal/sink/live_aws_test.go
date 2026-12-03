package sink

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The S3 and SQS sinks against AWS itself. Skipped unless these are set,
// with AWS credentials in the environment:
//
//	SEAMLINE_LIVE_REGION     the region of both
//	SEAMLINE_LIVE_S3_BUCKET  a bucket the test may write under seamline-live-test/
//	SEAMLINE_LIVE_SQS_QUEUE  a queue URL the test may send to and read from
//
// It leaves a handful of small objects and reads its own message back.
func TestS3AndSQSSinksAgainstAWS(t *testing.T) {
	region, bucket, queue := os.Getenv("SEAMLINE_LIVE_REGION"), os.Getenv("SEAMLINE_LIVE_S3_BUCKET"), os.Getenv("SEAMLINE_LIVE_SQS_QUEUE")
	if region == "" || bucket == "" || queue == "" {
		t.Skip("set SEAMLINE_LIVE_REGION, SEAMLINE_LIVE_S3_BUCKET and SEAMLINE_LIVE_SQS_QUEUE to run against AWS")
	}
	cli := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("aws", append(args, "--region", region, "--output", "json")...).CombinedOutput()
		if err != nil {
			t.Fatalf("aws %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	sinks := []Config{
		{Kind: "sqs", QueueURL: queue, Region: region},
		{Kind: "s3", Bucket: bucket, Prefix: "seamline-live-test", Region: region, IncludeEvidence: true},
	}
	out := Deliver(context.Background(), sinks, testRun(t), Options{})
	for _, d := range out {
		if !d.OK {
			t.Fatalf("delivery failed: %+v", d)
		}
	}
	base := "seamline-live-test/app=orders-api/env=staging/date=2026-12-02/run=r20261202t101500-0123456789ab"
	if out[1].Location != "s3://"+bucket+"/"+base {
		t.Fatalf("location %q", out[1].Location)
	}
	listed := cli("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", base+"/", "--query", "Contents[].Key")
	for _, f := range []string{"run.json", "findings.jsonl", "evidence/persona-swap/abc/request.txt"} {
		if !strings.Contains(listed, base+"/"+f) {
			t.Errorf("%s is not in the bucket:\n%s", f, listed)
		}
	}
	if strings.Contains(listed, "gate.json") {
		t.Error("a file that does not exist was stored")
	}
	// The event arrives on the queue and names where the files went.
	var got struct {
		Messages []struct{ Body, ReceiptHandle string }
	}
	raw := cli("sqs", "receive-message", "--queue-url", queue, "--wait-time-seconds", "10", "--max-number-of-messages", "1")
	if err := json.Unmarshal([]byte(raw), &got); err != nil || len(got.Messages) != 1 {
		t.Fatalf("no message on the queue: %v\n%s", err, raw)
	}
	var event struct {
		Type   string   `json:"type"`
		Stored []string `json:"stored"`
	}
	if err := json.Unmarshal([]byte(got.Messages[0].Body), &event); err != nil || event.Type != "seamline.run.finished" || len(event.Stored) != 1 || event.Stored[0] != out[1].Location {
		t.Fatalf("event %s", got.Messages[0].Body)
	}
	cli("sqs", "delete-message", "--queue-url", queue, "--receipt-handle", got.Messages[0].ReceiptHandle)
}
