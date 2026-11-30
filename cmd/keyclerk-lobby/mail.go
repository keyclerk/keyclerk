// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strings"
	"time"
)

// Smarthost submits to one relay on 587 with STARTTLS and a login (point 21); the relay signs DKIM. Never direct to
// recipients. The envelope sender is an organisation mailbox, so bounces go there (point 39).
type Smarthost struct {
	Addr         string // host:587
	User, Pass   string
	From         string // the header From, on the lobby's subdomain
	EnvelopeFrom string
	TLS          *tls.Config // system roots plus a configured bundle (point 17)
}

func (s *Smarthost) Send(to, subject, body string) error {
	if strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("a header holds no line break")
	}
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", s.Addr, 15*time.Second)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	cfg := s.TLS
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg = cfg.Clone()
	cfg.ServerName, cfg.MinVersion = host, tls.VersionTLS12
	if err := c.StartTLS(cfg); err != nil {
		return fmt.Errorf("the smarthost offers no STARTTLS: %v", err) // never send in the clear
	}
	if s.User != "" {
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Pass, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(s.EnvelopeFrom); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nAuto-Submitted: auto-generated\r\n\r\n%s",
		s.From, to, subject, time.Now().UTC().Format(time.RFC1123Z),
		strings.ReplaceAll(strings.ReplaceAll(body, "\r", ""), "\n", "\r\n")) // CRLF only, never a bare CR
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// DirMailer writes each mail to a file instead of sending it: for demos and the cross-language tests only. The lobby
// says so on every start; a deployment never sets it.
type DirMailer struct{ Dir string }

func (d *DirMailer) Send(to, subject, body string) error {
	if strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("a header holds no line break")
	}
	name := fmt.Sprintf("%s/%d.eml", d.Dir, time.Now().UnixNano())
	return os.WriteFile(name, []byte("To: "+to+"\nSubject: "+subject+"\n\n"+body), 0o600)
}
