package operator

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// The conversation on one channel. The operator speaks first:
//
//	hello    {v, epk, id, sig}      a key pair made for this channel only, signed
//	                                with the operator's identity key
//	request  {epk, cert, sig, box}  the Core's key pair for this channel, the
//	                                command certificate, the signature over both
//	                                keys, the agent id and the sealed request
//
// Everything after that, and the request itself, is sealed with AES-256-GCM
// under keys only the two ends can derive (X25519, HKDF-SHA256). A signature
// covers the operator's one-time key, so it can't be used a second time.
const (
	helloContext   = "nexora-operate-hello-v1"
	requestContext = "nexora-operate-request-v1"
	fromCore       = "nexora-operate-v1 core"
	fromOperator   = "nexora-operate-v1 operator"
	// CommandName is the subject of the Core's command certificate.
	CommandName = "nexora-command"
	// MaxFrame bounds one frame on the socket.
	MaxFrame = 1 << 20
	// requestWait is how long a hello stays good.
	requestWait = 30 * time.Second
)

// Frame kinds, the first byte of a sealed frame.
const (
	FrameOutput  = 'o' // operator → Core: raw output
	FrameNote    = 'n' // operator → Core: JSON progress ({job}, {offset})
	FrameResult  = 'r' // operator → Core: JSON Result, the last frame
	FrameInput   = 'i' // Core → operator: raw keyboard input
	FrameResize  = 'w' // Core → operator: JSON {cols, rows}
	FrameCredit  = 'c' // Core → operator: uint32, more output bytes welcome
	FrameHangup  = 'x' // Core → operator: end the terminal
	sealOverhead = 16
)

// Hello is the operator's first message.
type Hello struct {
	V   int    `json:"v"`
	EPK []byte `json:"epk"`
	ID  []byte `json:"id"`
	Sig []byte `json:"sig"`
}

// SignedRequest is the Core's answer to a hello.
type SignedRequest struct {
	EPK  []byte `json:"epk"`
	Cert []byte `json:"cert"`
	Sig  []byte `json:"sig"`
	Box  []byte `json:"box"`
}

func writeFrame(w io.Writer, b []byte) error {
	if len(b) > MaxFrame {
		return errors.New("frame too large")
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	_, err := w.Write(append(out, b...))
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > MaxFrame {
		return nil, errors.New("frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func hkdf(secret, salt []byte, info string) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(secret)
	exp := hmac.New(sha256.New, ext.Sum(nil))
	exp.Write([]byte(info))
	exp.Write([]byte{1})
	return exp.Sum(nil)
}

// half is one direction of a sealed channel.
type half struct {
	aead cipher.AEAD
	n    uint64
}

func newHalf(key []byte) half {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // 32 bytes by construction
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return half{aead: aead}
}

func (h *half) nonce() []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[4:], h.n)
	h.n++
	return b
}

func (h *half) seal(b []byte) []byte { return h.aead.Seal(nil, h.nonce(), b, nil) }
func (h *half) open(b []byte) ([]byte, error) {
	return h.aead.Open(nil, h.nonce(), b, nil)
}

// Channel is an authenticated, sealed connection to the Core.
type Channel struct {
	conn io.ReadWriteCloser
	in   half
	mu   sync.Mutex
	out  half
}

// Send seals and sends one frame.
func (c *Channel) Send(kind byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeFrame(c.conn, c.out.seal(append([]byte{kind}, payload...)))
}

// SendJSON sends v as a frame.
func (c *Channel) SendJSON(kind byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.Send(kind, b)
}

// Receive returns the next frame.
func (c *Channel) Receive() (kind byte, payload []byte, err error) {
	b, err := readFrame(c.conn)
	if err != nil {
		return 0, nil, err
	}
	p, err := c.in.open(b)
	if err != nil || len(p) == 0 {
		return 0, nil, errors.New("a frame could not be opened")
	}
	return p[0], p[1:], nil
}

// Close ends the channel.
func (c *Channel) Close() error { return c.conn.Close() }

// signedBytes is what the command key signs.
func signedBytes(agentID string, operatorEPK, coreEPK, box []byte) []byte {
	sum := sha256.Sum256(box)
	b := bytes.NewBufferString(requestContext)
	b.WriteByte(0)
	b.WriteString(agentID)
	b.WriteByte(0)
	b.Write(operatorEPK)
	b.Write(coreEPK)
	b.Write(sum[:])
	return b.Bytes()
}

func derive(priv *ecdh.PrivateKey, peer, operatorEPK, coreEPK []byte) (core, operator []byte, err error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, nil, err
	}
	salt := sha256.Sum256(append(append([]byte{}, operatorEPK...), coreEPK...))
	return hkdf(secret, salt[:], fromCore), hkdf(secret, salt[:], fromOperator), nil
}

// verifyCommand checks that the certificate is the Core's command
// certificate. Agents hold certificates of the same CA, so the purpose and
// the name matter as much as the signature.
func verifyCommand(ca *x509.Certificate, der, msg, sig []byte, now time.Time) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("the command certificate can't be read")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		var ce x509.CertificateInvalidError
		if errors.As(err, &ce) && ce.Reason == x509.Expired {
			return fmt.Errorf("the command certificate is not valid at %s by this host's clock; check the time here and on the Core", now.UTC().Format(time.RFC3339))
		}
		return errors.New("the request is not from the Core this host trusts; if the Core was reinstalled, enroll again and run `nexora-agent operator allow` again")
	}
	if cert.Subject.CommonName != CommandName {
		return errors.New("the certificate is not meant for commands")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("the command certificate has an unexpected key")
	}
	sum := sha512.Sum384(msg)
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("the signature is wrong")
	}
	return nil
}

type deadliner interface{ SetReadDeadline(time.Time) error }

// accept greets the Core and returns the channel with the opened request.
// load gives the configuration as it is when the request arrives.
func accept(conn io.ReadWriteCloser, id ed25519.PrivateKey, load func() (*Config, error), now func() time.Time) (*Channel, []byte, *Config, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	epk := eph.PublicKey().Bytes()
	hello, err := json.Marshal(Hello{V: 1, EPK: epk, ID: id.Public().(ed25519.PublicKey), Sig: ed25519.Sign(id, append([]byte(helloContext+"\x00"), epk...))})
	if err != nil {
		return nil, nil, nil, err
	}
	if d, ok := conn.(deadliner); ok {
		_ = d.SetReadDeadline(time.Now().Add(requestWait))
		defer func() { _ = d.SetReadDeadline(time.Time{}) }()
	}
	if err := writeFrame(conn, hello); err != nil {
		return nil, nil, nil, err
	}
	raw, err := readFrame(conn)
	if err != nil {
		return nil, nil, nil, err
	}
	var req SignedRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, nil, nil, errors.New("the request can't be read")
	}
	cfg, err := load()
	if err != nil {
		return nil, nil, nil, err
	}
	ca, err := cfg.ca()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := verifyCommand(ca, req.Cert, signedBytes(cfg.AgentID, epk, req.EPK, req.Box), req.Sig, now()); err != nil {
		return nil, nil, nil, err
	}
	core, operator, err := derive(eph, req.EPK, epk, req.EPK)
	if err != nil {
		return nil, nil, nil, err
	}
	ch := &Channel{conn: conn, in: newHalf(core), out: newHalf(operator)}
	body, err := ch.in.open(req.Box)
	if err != nil {
		return nil, nil, nil, errors.New("the request can't be opened")
	}
	return ch, body, cfg, nil
}

// Command is the Core's signing identity, for tests.
type Command struct {
	Key  *ecdsa.PrivateKey
	Cert []byte
}

// Dial is the Core's half of the conversation: it answers the operator's
// hello with a signed request. The Core has its own implementation; this one
// is for tests and shows how it is done.
func Dial(conn io.ReadWriteCloser, cmd Command, agentID string, body []byte) (*Channel, ed25519.PublicKey, error) {
	raw, err := readFrame(conn)
	if err != nil {
		return nil, nil, err
	}
	var hello Hello
	if err := json.Unmarshal(raw, &hello); err != nil {
		return nil, nil, err
	}
	if len(hello.ID) != ed25519.PublicKeySize || !ed25519.Verify(hello.ID, append([]byte(helloContext+"\x00"), hello.EPK...), hello.Sig) {
		return nil, nil, errors.New("bad hello")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	epk := eph.PublicKey().Bytes()
	core, operator, err := derive(eph, hello.EPK, hello.EPK, epk)
	if err != nil {
		return nil, nil, err
	}
	ch := &Channel{conn: conn, in: newHalf(operator), out: newHalf(core)}
	box := ch.out.seal(body)
	sum := sha512.Sum384(signedBytes(agentID, hello.EPK, epk, box))
	sig, err := ecdsa.SignASN1(rand.Reader, cmd.Key, sum[:])
	if err != nil {
		return nil, nil, err
	}
	out, err := json.Marshal(SignedRequest{EPK: epk, Cert: cmd.Cert, Sig: sig, Box: box})
	if err != nil {
		return nil, nil, err
	}
	return ch, hello.ID, writeFrame(conn, out)
}
