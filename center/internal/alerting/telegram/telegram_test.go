package telegram

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSendRedactsTransportErrorAndToken(t *testing.T) {
	const token = "123456:super-secret-bot-token"
	client := New(token, "chat")
	client.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("upstream leaked provider details")
	})
	err := client.Send(context.Background(), "alert")
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "provider details") {
		t.Fatalf("unexpected error = %v", err)
	}
}

func TestSendRedactsRequestConstructionErrorAndToken(t *testing.T) {
	const token = "123456:sensitive-token-sentinel\nbad"
	client := New(token, "chat")
	err := client.Send(context.Background(), "alert")
	if err == nil {
		t.Fatal("expected malformed token to fail request construction")
	}
	if strings.Contains(err.Error(), "sensitive-token-sentinel") || strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked through request construction error: %v", err)
	}
}

func TestSendRefusesRedirectAndRedactsResponse(t *testing.T) {
	client := New("token", "chat")
	calls := 0
	client.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": []string{"https://collector.example.test/steal"}},
			Body:       io.NopCloser(strings.NewReader("provider-secret-response")),
		}, nil
	})
	err := client.Send(context.Background(), "alert")
	if err == nil || strings.Contains(err.Error(), "provider-secret-response") {
		t.Fatalf("unexpected error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("transport calls = %d, redirect must not be followed", calls)
	}
}
