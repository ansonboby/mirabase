package mirabase

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"
)

const (
	testWebhookSecret  = "whsec_test"
	testWebhookBody    = `{"type":"space.changes"}`
	testWebhookHeader  = "t=1700000000,v1=c61dd2e85730e87bcc01da4f3def4257fa40c61c6e792a34051971ee140f7579"
	testWebhookNowUnix = 1700000100
)

func testWebhookParams(now int64) *WebhookVerifyParams {
	return &WebhookVerifyParams{
		Tolerance: 5 * time.Minute,
		Now:       func() time.Time { return time.Unix(now, 0) },
	}
}

func TestWebhookSignatureVerifiesAgainstTheRawBody(t *testing.T) {
	if !VerifyWebhookSignature(testWebhookSecret, testWebhookHeader, []byte(testWebhookBody), testWebhookParams(testWebhookNowUnix)) {
		t.Fatal("the shared vector should verify")
	}
}

func TestWebhookSignatureRejections(t *testing.T) {
	tests := []struct {
		name   string
		secret string
		header string
		body   string
		now    int64
	}{
		{"changed body", testWebhookSecret, testWebhookHeader, `{"type":"space.deleted"}`, testWebhookNowUnix},
		{"another secret", "whsec_other", testWebhookHeader, testWebhookBody, testWebhookNowUnix},
		{"too old", testWebhookSecret, testWebhookHeader, testWebhookBody, 1700000301},
		{"too far in the future", testWebhookSecret, testWebhookHeader, testWebhookBody, 1700000000 - 301},
		{"empty header", testWebhookSecret, "", testWebhookBody, testWebhookNowUnix},
		{"no v1", testWebhookSecret, "t=1700000000", testWebhookBody, testWebhookNowUnix},
		{"no t", testWebhookSecret, "v1=c61dd2e85730e87bcc01da4f3def4257fa40c61c6e792a34051971ee140f7579", testWebhookBody, testWebhookNowUnix},
		{"uppercase hex is ignored", testWebhookSecret, "t=1700000000,v1=C61DD2E85730E87BCC01DA4F3DEF4257FA40C61C6E792A34051971EE140F7579", testWebhookBody, testWebhookNowUnix},
		{"13-digit timestamp", testWebhookSecret, "t=17000000000,v1=c61dd2e85730e87bcc01da4f3def4257fa40c61c6e792a34051971ee140f7579", testWebhookBody, testWebhookNowUnix},
		{"non-ASCII digits", testWebhookSecret, "t=١٧٠٠٠٠٠٠٠٠,v1=c61dd2e85730e87bcc01da4f3def4257fa40c61c6e792a34051971ee140f7579", testWebhookBody, testWebhookNowUnix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if VerifyWebhookSignature(tt.secret, tt.header, []byte(tt.body), testWebhookParams(tt.now)) {
				t.Fatal("expected the signature to be rejected")
			}
		})
	}
}

func TestWebhookSignatureAcceptsAKeyRotation(t *testing.T) {
	header := "t=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000,v1=c61dd2e85730e87bcc01da4f3def4257fa40c61c6e792a34051971ee140f7579"
	if !VerifyWebhookSignature(testWebhookSecret, header, []byte(testWebhookBody), testWebhookParams(testWebhookNowUnix)) {
		t.Fatal("one matching v1 among several should verify")
	}
}

func TestWebhookSignatureDefaults(t *testing.T) {
	// nil params: five minutes of tolerance and the current time.
	if VerifyWebhookSignature(testWebhookSecret, testWebhookHeader, []byte(testWebhookBody), nil) {
		t.Fatal("the shared vector is in the past, so it should fail without a fixed Now")
	}
	now := time.Now()
	header := "t=" + strconv.FormatInt(now.Unix(), 10)
	header += ",v1=" + signForTest(testWebhookSecret, now.Unix(), testWebhookBody)
	if !VerifyWebhookSignature(testWebhookSecret, header, []byte(testWebhookBody), nil) {
		t.Fatal("a fresh signature should verify with nil params")
	}
}

func TestParseWebhook(t *testing.T) {
	var payload struct {
		Type string `json:"type"`
	}
	err := ParseWebhook(testWebhookSecret, testWebhookHeader, []byte(testWebhookBody), &payload, testWebhookParams(testWebhookNowUnix))
	if err != nil {
		t.Fatalf("ParseWebhook: %v", err)
	}
	if payload.Type != "space.changes" {
		t.Fatalf("Type = %q, want space.changes", payload.Type)
	}

	err = ParseWebhook(testWebhookSecret, testWebhookHeader, []byte(`{"type":"space.deleted"}`), &payload, testWebhookParams(testWebhookNowUnix))
	if !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("changed body: err = %v, want ErrInvalidWebhookSignature", err)
	}
}

// signForTest builds a signature with the same primitives as the SDK, so the
// default-parameters test does not depend on the SDK's own parsing.
func signForTest(secret string, timestamp int64, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}
