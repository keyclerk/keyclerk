// SPDX-License-Identifier: EUPL-1.2

// keyclerk-lobby is the lobby of decision 0036: one public, unauthenticated entry several KeyClerk homes share. It
// holds no records key, no person index and no broker; homes pull sealed requests from it and it never connects to a
// home. Standard library only, plus go/kccanon (KeyClerk's byte formats, held to the Python engine by vectors).
//
// It serves plain HTTP behind the deployment's TLS terminator; requester pages and home calls can listen apart.
package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"keyclerk.invalid/kccanon"
)

const version = "0.0.0-dev"

// Config is the lobby's one configuration file. Secrets are never in it: the key files and the smarthost password come
// from paths and the environment.
type Config struct {
	PublicListen   string   `json:"public_listen"`
	HomeListen     string   `json:"home_listen"`
	BaseURL        string   `json:"base_url"` // https://lobby.example.org
	StateDir       string   `json:"state_dir"`
	EphemeralOK    bool     `json:"ephemeral_ok"`
	LobbyKeyFile   string   `json:"lobby_key_file"`   // 64 hex characters: the Ed25519 seed
	RoutingKeyFile string   `json:"routing_key_file"` // 64 hex characters
	Homes          []Home   `json:"homes"`
	ClientHeader   string   `json:"client_header"`
	Proxies        []string `json:"trusted_proxies"`
	Smarthost      string   `json:"smarthost"`
	SMTPUser       string   `json:"smtp_user"` // the password is in KCL_SMTP_PASSWORD
	MailFrom       string   `json:"mail_from"`
	EnvelopeFrom   string   `json:"envelope_from"`
	Budgets        *Budgets `json:"budgets"`
	DevMailDir     string   `json:"dev_mail_dir"`           // demos and tests: mails become files, nothing is sent
	NextKeyFile    string   `json:"next_lobby_key_file"`    // key rollover: announced in every answer (point 34)
	PreviousKeyIDs []string `json:"previous_lobby_key_ids"` // key rollover: still accepted from homes
	PowBits        int      `json:"pow_bits"`               // proof of work on the start forms; 0 (default) is off
	MetricsListen  string   `json:"metrics_listen"`         // a loopback address for the metrics; empty is off
	CABundleFile   string   `json:"ca_bundle_file"`         // PEM roots trusted for the smarthost besides the system's
	Theme          *Theme   `json:"theme"`                  // the organisation's name, accent, logo and help contact
}

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	cfgPath := flag.String("config", "", "the configuration file (JSON)")
	printKey := flag.Bool("print-key", false, "print the lobby's public key and key id, for the homes to pin, and exit")
	printEgress := flag.Bool("print-egress", false, "print the outbound connections the lobby needs (point 22) and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("keyclerk-lobby", version)
		return
	}
	if *printEgress {
		if err := egress(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "keyclerk-lobby:", err)
			os.Exit(2)
		}
		return
	}
	if err := run(*cfgPath, *printKey); err != nil {
		fmt.Fprintln(os.Stderr, "keyclerk-lobby:", err)
		os.Exit(2)
	}
}

func readHex32(path, what string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", what, err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("%s holds 64 hex characters", what)
	}
	return k, nil
}

func run(path string, printKey bool) error {
	if path == "" {
		return errors.New("-config is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return fmt.Errorf("the configuration does not read: %v", err)
	}
	seed, err := readHex32(c.LobbyKeyFile, "lobby_key_file")
	if err != nil {
		return err
	}
	key := ed25519.NewKeyFromSeed(seed)
	if printKey {
		pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
		fmt.Println(pub, kccanon.KeyID(pub))
		return nil
	}
	routingKey, err := readHex32(c.RoutingKeyFile, "routing_key_file")
	if err != nil {
		return err
	}
	u, err := url.Parse(c.BaseURL)
	devLocal := c.DevMailDir != "" && u != nil && u.Scheme == "http" && u.Hostname() == "localhost"
	if err != nil || (u.Scheme != "https" && !devLocal) || u.Host == "" || u.Path != "" {
		return errors.New("base_url is https://host with no path (the lobby has its own host, point 16); " +
			"plain http only for http://localhost with dev_mail_dir, for trying it out")
	}
	if devLocal {
		fmt.Fprintln(os.Stderr, "keyclerk-lobby: DEV: plain http on localhost; never in a deployment")
	}
	if len(c.Homes) == 0 {
		return errors.New("no homes are registered")
	}
	src := ClientSource{Header: c.ClientHeader}
	if src.Header != "" && src.Header != "X-Forwarded-For" && src.Header != "Forwarded" && src.Header != "PROXY" {
		return errors.New("client_header is X-Forwarded-For, Forwarded, PROXY (protocol v2) or empty (the peer)")
	}
	for _, p := range c.Proxies {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %v", err)
		}
		src.Proxies = append(src.Proxies, pr)
	}
	if src.Header != "" && len(src.Proxies) == 0 {
		return errors.New("a forwarded header is read only from trusted_proxies; list them")
	}
	store, err := OpenStore(c.StateDir, c.EphemeralOK)
	if err != nil {
		return err
	}
	b := defaultBudgets
	if c.Budgets != nil {
		b = *c.Budgets
	}
	tlsCfg, err := smtpTLS(c.CABundleFile)
	if err != nil {
		return err
	}
	var mailer Mailer = &Smarthost{Addr: c.Smarthost, User: c.SMTPUser, Pass: os.Getenv("KCL_SMTP_PASSWORD"),
		From: c.MailFrom, EnvelopeFrom: c.EnvelopeFrom, TLS: tlsCfg}
	if c.DevMailDir != "" {
		fmt.Fprintln(os.Stderr, "keyclerk-lobby: DEV MAIL: mails are written to", c.DevMailDir, "and never sent")
		mailer = &DirMailer{Dir: c.DevMailDir}
	} else if c.Smarthost == "" {
		return errors.New("smarthost is required (host:587)")
	}
	l, err := NewLobby(key, c.Homes, u.Hostname(), c.BaseURL, routingKey, store, mailer, b, time.Now)
	if err != nil {
		return err
	}
	if c.NextKeyFile != "" || len(c.PreviousKeyIDs) > 0 {
		var next ed25519.PrivateKey
		if c.NextKeyFile != "" {
			s, err := readHex32(c.NextKeyFile, "next_lobby_key_file")
			if err != nil {
				return err
			}
			next = ed25519.NewKeyFromSeed(s)
		}
		l.Rollover(next, c.PreviousKeyIDs)
	}
	th, err := loadTheme(c.Theme)
	if err != nil {
		return err
	}
	l.theme = th
	if c.PowBits < 0 || c.PowBits > 24 {
		return errors.New("pow_bits is 0 (off) to 24")
	}
	if c.PowBits > 0 {
		l.work = NewWork(c.PowBits, time.Now)
	}
	if c.MetricsListen != "" {
		host, _, err := net.SplitHostPort(c.MetricsListen)
		if ip, perr := netip.ParseAddr(host); err != nil || perr != nil || !ip.IsLoopback() {
			return errors.New("metrics_listen is a loopback address with a port (point 22)")
		}
	}
	errs := make(chan error, 3)
	serve := func(addr string, h http.Handler) {
		s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errs <- err
			return
		}
		if src.Header == "PROXY" {
			ln = ProxyListener(ln, src.Proxies)
		}
		errs <- s.Serve(ln)
	}
	if c.MetricsListen != "" {
		go func() { errs <- http.ListenAndServe(c.MetricsListen, l.metrics.Handler()) }()
	}
	if c.PublicListen == c.HomeListen {
		mux := http.NewServeMux()
		mux.Handle("/home/", l.Homes())
		mux.Handle("/", l.Public(src))
		go serve(c.PublicListen, mux)
	} else {
		go serve(c.PublicListen, l.Public(src))
		go serve(c.HomeListen, l.Homes())
	}
	return <-errs
}

// egress prints the lobby's outbound needs from its configuration: DNS, NTP and the smarthost, nothing else (point 22).
func egress(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	fmt.Println("# keyclerk-lobby outbound: allow exactly these, deny the rest")
	fmt.Println("udp/53 tcp/53  to the configured DNS resolvers")
	fmt.Println("udp/123        to the configured NTP servers")
	if c.Smarthost != "" {
		fmt.Println("tcp to " + c.Smarthost + " (SMTP submission with STARTTLS)")
	}
	fmt.Println("# inbound: the public listener from the TLS terminator; the home listener from the homes' egress")
	return nil
}

// smtpTLS trusts the system roots plus an optional PEM bundle (point 17: TLS stays ordinary, so a deployment behind a
// TLS-intercepting relay adds its root instead of turning verification off).
func smtpTLS(bundle string) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if bundle != "" {
		pem, err := os.ReadFile(bundle)
		if err != nil {
			return nil, fmt.Errorf("ca_bundle_file: %v", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_bundle_file holds no PEM certificate")
		}
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}
