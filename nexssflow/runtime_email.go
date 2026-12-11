package nexssflow

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	texttemplate "text/template"
	"time"

	"github.com/nexssp/auth"
)

type smtpEmailConfig struct {
	Host                  string
	Port                  int
	Username              string
	Password              string
	From                  string
	TLSMode               string
	BaseOrigin            string
	AllowInsecureLoopback bool
}

type smtpDeliveryConfig struct {
	host     string
	port     int
	username string
	password string
	tlsMode  string
}

type renderedAuthEmail struct {
	from string
	to   string
	mime []byte
}

type authEmailRenderer struct {
	baseOrigin string
	from       *mail.Address
}

// AuthEmailDelivery is the host-owned boundary between authentication email
// rendering and the selected delivery transport.
type AuthEmailDelivery interface {
	Deliver(context.Context, string, string, []byte) error
}

type smtpEmailDelivery struct {
	config smtpDeliveryConfig
}

// smtpAuthEmailSender composes the host-owned branded renderer with a delivery
// driver. The renderer owns links and message content; SMTP only delivers MIME.
type smtpAuthEmailSender struct {
	renderer *authEmailRenderer
	delivery AuthEmailDelivery
}

//go:embed templates/email_login_code.tmpl
var authEmailTemplates embed.FS

// NewSMTPAuthEmailDelivery creates an SMTP delivery adapter. Plain SMTP is
// intentionally restricted to loopback hosts for local Mailpit development.
func NewSMTPAuthEmailDelivery(host string, port int, username, password, tlsMode string) (AuthEmailDelivery, error) {
	return newSMTPEmailDelivery(smtpDeliveryConfig{host: host, port: port, username: username, password: password, tlsMode: tlsMode})
}

// NewAuthEmailSender combines Auth-owned message rendering with a delivery
// adapter. Delivery cannot control authentication policy or message contents.
func NewAuthEmailSender(baseOrigin, from string, delivery AuthEmailDelivery) (auth.EmailSender, error) {
	return newAuthEmailSender(baseOrigin, from, delivery, false)
}

func newAuthEmailSender(baseOrigin, from string, delivery AuthEmailDelivery, allowInsecureLoopback bool) (*smtpAuthEmailSender, error) {
	if delivery == nil {
		return nil, errors.New("authentication email delivery is required")
	}
	renderer, err := newAuthEmailRenderer(baseOrigin, from, allowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	return &smtpAuthEmailSender{renderer: renderer, delivery: delivery}, nil
}

func newSMTPAuthEmailSender(config smtpEmailConfig) (*smtpAuthEmailSender, error) {
	renderer, err := newAuthEmailRenderer(config.BaseOrigin, config.From, config.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	delivery, err := newSMTPEmailDelivery(smtpDeliveryConfig{
		host: config.Host, port: config.Port, username: config.Username,
		password: config.Password, tlsMode: config.TLSMode,
	})
	if err != nil {
		return nil, err
	}
	return &smtpAuthEmailSender{renderer: renderer, delivery: delivery}, nil
}

func newAuthEmailRenderer(baseOrigin, fromValue string, allowInsecureLoopback bool) (*authEmailRenderer, error) {
	origin, err := url.Parse(baseOrigin)
	if err != nil || !origin.IsAbs() || origin.Host == "" || origin.User != nil || (origin.Scheme != runtimeHTTPSScheme && origin.Scheme != runtimeHTTPScheme) || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("auth email base origin is invalid")
	}
	if origin.Scheme == runtimeHTTPScheme {
		hostname := origin.Hostname()
		ip := net.ParseIP(hostname)
		loopback := strings.EqualFold(hostname, "localhost") || (ip != nil && ip.IsLoopback())
		if !allowInsecureLoopback || !loopback {
			return nil, errors.New("auth email base origin must use HTTPS except for explicitly enabled loopback development")
		}
	}
	from, err := mail.ParseAddress(fromValue)
	if err != nil || from.Address == "" || strings.ContainsAny(from.Address, "\r\n\x00") {
		return nil, errors.New("authentication email sender address is invalid")
	}
	return &authEmailRenderer{baseOrigin: strings.TrimRight(baseOrigin, "/"), from: from}, nil
}

func newSMTPEmailDelivery(config smtpDeliveryConfig) (*smtpEmailDelivery, error) {
	if config.host == "" || strings.ContainsAny(config.host, " \t\r\n\x00:/") || config.port < 1 || config.port > 65535 {
		return nil, errors.New("SMTP host and port are invalid")
	}
	if config.tlsMode == "plain" {
		if err := validatePlainSMTPConfig(config); err != nil {
			return nil, err
		}
		return &smtpEmailDelivery{config: config}, nil
	}
	if err := validateAuthenticatedSMTPConfig(config); err != nil {
		return nil, err
	}
	return &smtpEmailDelivery{config: config}, nil
}

func validatePlainSMTPConfig(config smtpDeliveryConfig) error {
	ip := net.ParseIP(config.host)
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(config.host, "localhost") {
		return errors.New("plain SMTP is restricted to loopback hosts")
	}
	if config.username != "" || config.password != "" {
		return errors.New("plain SMTP must not use credentials")
	}
	return nil
}

func validateAuthenticatedSMTPConfig(config smtpDeliveryConfig) error {
	if config.username == "" || config.password == "" || strings.ContainsAny(config.username, "\r\n\x00") || strings.ContainsAny(config.password, "\r\n\x00") {
		return errors.New("SMTP authentication credentials are required")
	}
	if config.tlsMode != smtpTLSModeStartTLS && config.tlsMode != smtpTLSModeImplicit {
		return errors.New("SMTP TLS mode must be starttls, implicit, or loopback-only plain")
	}
	if (config.tlsMode == smtpTLSModeImplicit && config.port != 465) || (config.tlsMode == smtpTLSModeStartTLS && config.port == 465) {
		return errors.New("use SMTP port 465 with implicit TLS or a non-465 port with STARTTLS")
	}
	return nil
}

func (sender *smtpAuthEmailSender) SendAuthEmail(ctx context.Context, message auth.AuthEmail) error {
	if sender == nil || sender.renderer == nil || sender.delivery == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("auth email sender is unavailable")
	}
	rendered, err := sender.renderer.render(message)
	if err != nil {
		return err
	}
	return sender.delivery.Deliver(ctx, rendered.from, rendered.to, rendered.mime)
}

func (renderer *authEmailRenderer) render(message auth.AuthEmail) (renderedAuthEmail, error) {
	if renderer == nil || renderer.from == nil {
		return renderedAuthEmail{}, errors.New("auth email renderer is unavailable")
	}
	to, err := mail.ParseAddress(message.To)
	if err != nil || to.Address == "" || strings.ContainsAny(message.To, "\r\n\x00") {
		return renderedAuthEmail{}, errors.New("authentication email recipient is invalid")
	}
	var subject, body string
	switch message.Kind {
	case auth.EmailPasswordReset:
		if !validAuthEmailToken(message.Token) || message.ExpiresAt.IsZero() {
			return renderedAuthEmail{}, errors.New("authentication email token is invalid")
		}
		link := renderer.baseOrigin + "/reset-password#token=" + url.QueryEscape(message.Token)
		subject = "Reset your NFlow password"
		body = "Use this one-time link to choose a new password:\n\n" + link + "\n\nThis link expires at " + message.ExpiresAt.UTC().Format(time.RFC3339) + ". If you did not request this, you can ignore this message.\n"
	case auth.EmailVerifyAddress:
		if !validAuthEmailToken(message.Token) || message.ExpiresAt.IsZero() {
			return renderedAuthEmail{}, errors.New("authentication email token is invalid")
		}
		link := renderer.baseOrigin + "/verify-email#token=" + url.QueryEscape(message.Token)
		subject = "Verify your NFlow email address"
		body = "Use this one-time link to verify your email address:\n\n" + link + "\n\nThis link expires at " + message.ExpiresAt.UTC().Format(time.RFC3339) + ". If you did not request this, you can ignore this message.\n"
	case auth.EmailLoginCode:
		if !isSixDigitAuthEmailCode(message.Code) || message.ExpiresAt.IsZero() {
			return renderedAuthEmail{}, errors.New("authentication email code is invalid")
		}
		var err error
		body, err = renderAuthEmailLoginCode(message.Code, message.ExpiresAt)
		if err != nil {
			return renderedAuthEmail{}, err
		}
		subject = "Your sign-in code"
	default:
		return renderedAuthEmail{}, errors.New("unsupported authentication email kind")
	}
	mimeMessage := "From: " + renderer.from.String() + "\r\n" +
		"To: " + to.String() + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("UTF-8", subject) + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n")
	return renderedAuthEmail{from: renderer.from.Address, to: to.Address, mime: []byte(mimeMessage)}, nil
}

func validAuthEmailToken(token string) bool {
	return token != "" && len(token) <= 512 && !strings.ContainsAny(token, "\r\n\x00")
}

func isSixDigitAuthEmailCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func renderAuthEmailLoginCode(code string, expiresAt time.Time) (string, error) {
	content, err := authEmailTemplates.ReadFile("templates/email_login_code.tmpl")
	if err != nil {
		return "", fmt.Errorf("read authentication email template: %w", err)
	}
	template, err := texttemplate.New("email_login_code").Parse(string(content))
	if err != nil {
		return "", fmt.Errorf("parse authentication email template: %w", err)
	}
	var body strings.Builder
	if err := template.Execute(&body, struct {
		Code      string
		ExpiresAt string
	}{Code: code, ExpiresAt: expiresAt.UTC().Format(time.RFC3339)}); err != nil {
		return "", fmt.Errorf("render authentication email template: %w", err)
	}
	return body.String(), nil
}

func (delivery *smtpEmailDelivery) Deliver(ctx context.Context, from, to string, message []byte) error {
	if delivery == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("SMTP delivery is unavailable")
	}
	if !validSMTPMailbox(from) || !validSMTPMailbox(to) || len(message) == 0 {
		return errors.New("SMTP envelope and MIME message are invalid")
	}
	address := net.JoinHostPort(delivery.config.host, strconv.Itoa(delivery.config.port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("dial SMTP server: %w", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(10 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if deadlineErr := connection.SetDeadline(deadline); deadlineErr != nil {
		return fmt.Errorf("set SMTP deadline: %w", deadlineErr)
	}
	stopCancellation := context.AfterFunc(ctx, func() {
		if cancellationErr := connection.SetDeadline(time.Now()); cancellationErr != nil {
			slog.Default().Debug("interrupt canceled SMTP connection", "error", cancellationErr)
		}
	})
	defer stopCancellation()

	secureConnection := connection
	tlsConfig := &tls.Config{ServerName: delivery.config.host, MinVersion: tls.VersionTLS12}
	if delivery.config.tlsMode == smtpTLSModeImplicit {
		tlsConnection := tls.Client(connection, tlsConfig)
		if handshakeErr := tlsConnection.HandshakeContext(ctx); handshakeErr != nil {
			return fmt.Errorf("establish SMTP TLS: %w", handshakeErr)
		}
		secureConnection = tlsConnection
	}
	client, err := smtp.NewClient(secureConnection, delivery.config.host)
	if err != nil {
		return fmt.Errorf("start SMTP session: %w", err)
	}
	defer client.Close()
	if delivery.config.tlsMode == smtpTLSModeStartTLS {
		supported, _ := client.Extension("STARTTLS")
		if !supported {
			return errors.New("SMTP server does not offer STARTTLS")
		}
		if startTLSErr := client.StartTLS(tlsConfig); startTLSErr != nil {
			return fmt.Errorf("upgrade SMTP connection to TLS: %w", startTLSErr)
		}
	}
	if delivery.config.username != "" {
		if authErr := client.Auth(smtp.PlainAuth("", delivery.config.username, delivery.config.password, delivery.config.host)); authErr != nil {
			return fmt.Errorf("authenticate to SMTP server: %w", authErr)
		}
	}
	return sendSMTPMessage(client, from, to, message)
}

func sendSMTPMessage(client *smtp.Client, from, to string, message []byte) error {
	if mailErr := client.Mail(from); mailErr != nil {
		return fmt.Errorf("set SMTP sender: %w", mailErr)
	}
	if recipientErr := client.Rcpt(to); recipientErr != nil {
		return fmt.Errorf("set SMTP recipient: %w", recipientErr)
	}
	writer, dataErr := client.Data()
	if dataErr != nil {
		return fmt.Errorf("open SMTP message body: %w", dataErr)
	}
	if _, writeErr := writer.Write(message); writeErr != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", writeErr)
	}
	if closeErr := writer.Close(); closeErr != nil {
		return fmt.Errorf("finish SMTP message: %w", closeErr)
	}
	// A successful DATA response means the server accepted the message; QUIT is
	// connection cleanup and cannot turn an accepted delivery into a failure.
	if quitErr := client.Quit(); quitErr != nil {
		slog.Default().Debug("SMTP QUIT failed after accepted DATA", "error", quitErr)
	}
	return nil
}

func validSMTPMailbox(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && !strings.ContainsAny(value, "\r\n\x00")
}

var _ auth.EmailSender = (*smtpAuthEmailSender)(nil)
