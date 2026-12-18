package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Sign returns the signature headers of a webhook or callback body:
// HMAC-SHA256 over "timestamp.body" (spec §7.3). Receivers reject
// timestamps older than five minutes.
func Sign(secret string, body []byte, at time.Time) map[string]string {
	ts := strconv.FormatInt(at.Unix(), 10)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return map[string]string{
		"X-Approval-Timestamp": ts,
		"X-Approval-Signature": "v1=" + hex.EncodeToString(m.Sum(nil)),
	}
}

// Verify checks a signature from Sign (for receivers and tests).
func Verify(secret string, body []byte, ts, sig string, now time.Time, window time.Duration) error {
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("bad timestamp")
	}
	if d := now.Sub(time.Unix(t, 0)); d > window || d < -window {
		return errors.New("timestamp outside the replay window")
	}
	want := Sign(secret, body, time.Unix(t, 0))["X-Approval-Signature"]
	if !hmac.Equal([]byte(want), []byte(sig)) {
		return errors.New("bad signature")
	}
	return nil
}

// Email sends through SMTP (--smtp-url): smtps://host:465 for implicit
// TLS, smtp://host:587 with STARTTLS required (add ?insecure=1 only for a
// local relay or tests).
type Email struct {
	URL  string
	From string
	// Unsubscribe returns the one-click unsubscribe URL of a channel ("" for
	// none).
	Unsubscribe func(channelID string) string
}

func (e *Email) dial(ctx context.Context) (*smtp.Client, string, error) {
	u, err := url.Parse(e.URL)
	if err != nil {
		return nil, "", err
	}
	host := u.Hostname()
	port := u.Port()
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	switch u.Scheme {
	case "smtps":
		if port == "" {
			port = "465"
		}
		conn, err = (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}).
			DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	case "smtp":
		if port == "" {
			port = "587"
		}
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	default:
		return nil, "", fmt.Errorf("smtp url scheme must be smtp or smtps")
	}
	if err != nil {
		return nil, "", err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, "", err
	}
	if u.Scheme == "smtp" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				c.Close()
				return nil, "", err
			}
		} else if u.Query().Get("insecure") != "1" {
			c.Close()
			return nil, "", errors.New("smtp server does not offer STARTTLS")
		}
	}
	if u.User != nil {
		pw, _ := u.User.Password()
		if err := c.Auth(smtp.PlainAuth("", u.User.Username(), pw, host)); err != nil {
			c.Close()
			return nil, "", err
		}
	}
	return c, host, nil
}

// Send delivers m to address.
func (e *Email) Send(ctx context.Context, address, channelID, eventID string, m Message) error {
	c, host, err := e.dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Mail(e.From); err != nil {
		return err
	}
	if err := c.Rcpt(address); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", e.From)
	hdr("To", address)
	hdr("Subject", mime.QEncoding.Encode("utf-8", clean(m.Subject)))
	hdr("Date", time.Now().UTC().Format(time.RFC1123Z))
	hdr("Message-ID", "<"+uuid.NewString()+"@"+host+">")
	hdr("X-Approval-Event-Id", eventID)
	hdr("Auto-Submitted", "auto-generated")
	if e.Unsubscribe != nil && channelID != "" {
		if u := e.Unsubscribe(channelID); u != "" {
			hdr("List-Unsubscribe", "<"+u+">")
			hdr("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
		}
	}
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n")))
	_ = qp.Close()
	if _, err := w.Write(b.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Signal sends through signal-cli's JSON-RPC HTTP endpoint (--signal-rpc),
// send only.
type Signal struct {
	RPC     string // e.g. http://signal-cli:8080/api/v1/rpc
	Account string
	Client  *http.Client
}

// Send delivers m to an E.164 number.
func (s *Signal) Send(ctx context.Context, number, eventID string, m Message) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": eventID, "method": "send",
		"params": map[string]any{"account": s.Account, "recipient": []string{number}, "message": m.Text}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.RPC, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := s.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req) // #nosec G704 -- the operator's signal-cli endpoint
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("signal-cli: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("signal-cli: %w", err)
	}
	if out.Error != nil {
		return fmt.Errorf("signal-cli: %d %s", out.Error.Code, out.Error.Message)
	}
	return nil
}
