package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
	"golang.org/x/crypto/ssh"
)

// SSHOptions configures a persistent SSH outbound tunnel with password or private-key auth.
type SSHOptions struct {
	Tag                  string
	Server               string
	Username             string
	Password             string
	PrivateKey           string
	PrivateKeyPath       string
	PrivateKeyPassphrase string
	HostKey              string // optional authorized_keys line or base64 public key
	Outer                transport.OuterOptions
}

// SSHOutbound dials target TCP streams through a persistent SSH direct-tcpip channel pool.
type SSHOutbound struct {
	opts   SSHOptions
	mu     sync.Mutex
	client *ssh.Client
}

func NewSSHOutbound(opts SSHOptions) (*SSHOutbound, error) {
	if opts.Server == "" || opts.Username == "" {
		return nil, errors.New("ssh: server and username are required")
	}
	if opts.Outer.Transport == "" {
		opts.Outer.Transport = "tcp"
	}
	return &SSHOutbound{opts: opts}, nil
}

func (s *SSHOutbound) Tag() string { return s.opts.Tag }

func (s *SSHOutbound) Close() error {
	s.mu.Lock()
	c := s.client
	s.client = nil
	s.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (s *SSHOutbound) ensureClient(ctx context.Context) (*ssh.Client, error) {
	s.mu.Lock()
	if s.client != nil {
		c := s.client
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()

	var auths []ssh.AuthMethod
	if s.opts.Password != "" {
		auths = append(auths, ssh.Password(s.opts.Password))
	}
	pemData := []byte(strings.TrimSpace(s.opts.PrivateKey))
	if len(pemData) == 0 && s.opts.PrivateKeyPath != "" {
		data, err := os.ReadFile(s.opts.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("ssh read private key: %w", err)
		}
		pemData = data
	}
	if len(pemData) > 0 {
		var signer ssh.Signer
		var err error
		if s.opts.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pemData, []byte(s.opts.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(pemData)
		}
		if err != nil {
			return nil, fmt.Errorf("ssh parse private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if len(auths) == 0 {
		return nil, errors.New("ssh: password or private_key is required")
	}

	hkCallback := ssh.InsecureIgnoreHostKey()
	if strings.TrimSpace(s.opts.HostKey) != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.opts.HostKey))
		if err != nil {
			return nil, fmt.Errorf("ssh invalid host_key: %w", err)
		}
		hkCallback = ssh.FixedHostKey(pub)
	}

	raw, err := transport.DialOuterStream(ctx, s.opts.Server, s.opts.Outer)
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(raw, s.opts.Server, &ssh.ClientConfig{
		User:            s.opts.Username,
		Auth:            auths,
		HostKeyCallback: hkCallback,
	})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ssh handshake: %w", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	s.mu.Lock()
	s.client = client
	s.mu.Unlock()
	return client, nil
}

func (s *SSHOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	c, err := s.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.Dial("tcp", target)
	if err != nil {
		// Retry once on stale SSH connection.
		_ = s.Close()
		c, err = s.ensureClient(ctx)
		if err != nil {
			return nil, err
		}
		conn, err = c.Dial("tcp", target)
		if err != nil {
			return nil, err
		}
	}
	return conn, nil
}

func (s *SSHOutbound) OpenUDP(context.Context) (inbound.UDPHandler, error) {
	return nil, errors.New("ssh outbound does not support UDP")
}

var _ net.Conn
