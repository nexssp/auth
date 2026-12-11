package nexssflow

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/auth"
)

func TestAuthEmailRendererBuildsBrandedMessageWithoutDelivery(t *testing.T) {
	renderer, err := newAuthEmailRenderer("https://app.example.test/", "NFlow <auth@example.test>", false)
	if err != nil {
		t.Fatalf("newAuthEmailRenderer(): %v", err)
	}
	rendered, err := renderer.render(auth.AuthEmail{
		Kind:      auth.EmailPasswordReset,
		To:        "User <user@example.test>",
		Token:     "opaque+token/value",
		ExpiresAt: time.Date(2026, 12, 11, 12, 30, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("render(): %v", err)
	}
	if rendered.from != "auth@example.test" || rendered.to != "user@example.test" {
		t.Fatalf("rendered envelope = (%q, %q)", rendered.from, rendered.to)
	}
	message := string(rendered.mime)
	parsed, err := mail.ReadMessage(bytes.NewReader(rendered.mime))
	if err != nil {
		t.Fatalf("parse rendered MIME: %v", err)
	}
	from, err := mail.ParseAddress(parsed.Header.Get("From"))
	if err != nil || from.Name != "NFlow" || from.Address != "auth@example.test" {
		t.Errorf("From header = %q, %v", parsed.Header.Get("From"), err)
	}
	to, err := mail.ParseAddress(parsed.Header.Get("To"))
	if err != nil || to.Name != "User" || to.Address != "user@example.test" {
		t.Errorf("To header = %q, %v", parsed.Header.Get("To"), err)
	}
	for _, want := range []string{
		"Reset your NFlow password",
		"https://app.example.test/reset-password#token=opaque%2Btoken%2Fvalue",
		"2026-12-11T12:30:00Z",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("rendered MIME does not contain %q", want)
		}
	}
}

func TestSMTPAuthEmailSenderDelegatesRenderedMessageToDelivery(t *testing.T) {
	renderer, err := newAuthEmailRenderer("https://app.example.test", "auth@example.test", false)
	if err != nil {
		t.Fatal(err)
	}
	delivery := &recordingAuthEmailDelivery{}
	sender := &smtpAuthEmailSender{renderer: renderer, delivery: delivery}
	if err := sender.SendAuthEmail(context.Background(), auth.AuthEmail{
		Kind:      auth.EmailVerifyAddress,
		To:        "user@example.test",
		Token:     "verify-token",
		ExpiresAt: time.Date(2026, 12, 11, 12, 30, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("SendAuthEmail(): %v", err)
	}
	if delivery.calls != 1 || delivery.from != "auth@example.test" || delivery.to != "user@example.test" {
		t.Fatalf("delivery call = %#v", delivery)
	}
	if !strings.Contains(string(delivery.message), "https://app.example.test/verify-email#token=verify-token") {
		t.Fatalf("delivery received unexpected MIME: %s", delivery.message)
	}
}

func TestAuthEmailRendererRequiresHTTPSExceptLoopbackOptIn(t *testing.T) {
	for _, test := range []struct {
		name                  string
		origin                string
		allowInsecureLoopback bool
		wantError             bool
	}{
		{name: "public HTTP rejected", origin: "http://app.example.test", wantError: true},
		{name: "public HTTP rejected even with development opt-in", origin: "http://app.example.test", allowInsecureLoopback: true, wantError: true},
		{name: "loopback HTTP requires opt-in", origin: "http://127.0.0.1:18080", wantError: true},
		{name: "explicit loopback HTTP accepted", origin: "http://[::1]:18080", allowInsecureLoopback: true},
		{name: "HTTPS public origin accepted", origin: "https://app.example.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := newAuthEmailRenderer(test.origin, "auth@example.test", test.allowInsecureLoopback)
			if (err != nil) != test.wantError {
				t.Fatalf("newAuthEmailRenderer(%q) error = %v, wantError=%t", test.origin, err, test.wantError)
			}
		})
	}
	if _, err := NewAuthEmailSender("http://127.0.0.1:18080", "auth@example.test", &recordingAuthEmailDelivery{}); err == nil {
		t.Fatal("public NewAuthEmailSender accepted insecure loopback HTTP without an opt-in")
	}
}

func TestSMTPDeliveryTreatsAcceptedMessageAsDeliveredWhenQuitFails(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address type = %T, want *net.TCPAddr", listener.Addr())
	}
	port := address.Port
	serverResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer connection.Close()
		if _, writeErr := fmt.Fprint(connection, "220 local test server\r\n"); writeErr != nil {
			serverResult <- writeErr
			return
		}
		reader := bufio.NewReader(connection)
		accepted := false
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				serverResult <- readErr
				return
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				serverResult <- errors.New("empty SMTP command")
				return
			}
			switch strings.ToUpper(fields[0]) {
			case "EHLO", "HELO", "MAIL", "RCPT":
				if _, writeErr := fmt.Fprint(connection, "250 ok\r\n"); writeErr != nil {
					serverResult <- writeErr
					return
				}
			case "DATA":
				if _, writeErr := fmt.Fprint(connection, "354 send message\r\n"); writeErr != nil {
					serverResult <- writeErr
					return
				}
				for {
					dataLine, dataErr := reader.ReadString('\n')
					if dataErr != nil {
						serverResult <- dataErr
						return
					}
					if dataLine == ".\r\n" {
						break
					}
				}
				accepted = true
				if _, writeErr := fmt.Fprint(connection, "250 message accepted\r\n"); writeErr != nil {
					serverResult <- writeErr
					return
				}
			case "QUIT":
				if !accepted {
					serverResult <- errors.New("SMTP client quit before DATA was accepted")
					return
				}
				serverResult <- nil
				return
			default:
				serverResult <- fmt.Errorf("unexpected SMTP command %q", fields[0])
				return
			}
		}
	}()

	delivery, err := newSMTPEmailDelivery(smtpDeliveryConfig{host: "127.0.0.1", port: port, tlsMode: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("Subject: test\r\n\r\none-time link\r\n")
	if err := delivery.Deliver(context.Background(), "auth@example.test", "user@example.test", message); err != nil {
		t.Fatalf("Deliver() reported failure after SMTP accepted DATA: %v", err)
	}
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatalf("SMTP test server: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SMTP test server did not observe QUIT")
	}
}

type recordingAuthEmailDelivery struct {
	calls   int
	from    string
	to      string
	message []byte
}

func (delivery *recordingAuthEmailDelivery) Deliver(_ context.Context, from, to string, message []byte) error {
	delivery.calls++
	delivery.from = from
	delivery.to = to
	delivery.message = append([]byte(nil), message...)
	return nil
}
