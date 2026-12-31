// Local integration fixture only, built separately from the Rust server.
// Accept real ECH and browser HTTP/2, then forward HTTP/1.1 to loopback.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"sync"
	"time"
)

type edgeListener struct{ net.Listener }
type edgeConn struct {
	net.Conn
	initial  []byte
	settings []string
	reported bool
}
type edgeKey struct{}

func (l edgeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &edgeConn{Conn: c}, nil
}

// Capture only the HTTP/2 preface and first SETTINGS frame. The request
// handler can then check the browser window without retaining any payload.
func (c *edgeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.reported && n > 0 {
		c.initial = append(c.initial, b[:min(n, 1024-len(c.initial))]...)
		if len(c.initial) >= len(http2Preface)+9 {
			f := c.initial[len(http2Preface):]
			size := int(binary.BigEndian.Uint32(f[:4]) >> 8)
			if string(c.initial[:len(http2Preface)]) != http2Preface || size > 990 || f[3] != 4 || size%6 != 0 {
				return 0, fmt.Errorf("invalid HTTP/2 preface or SETTINGS")
			}
			if len(f) >= 9+size {
				for pos := 9; pos < 9+size; pos += 6 {
					c.settings = append(c.settings, fmt.Sprintf("%d=%d",
						binary.BigEndian.Uint16(f[pos:]), binary.BigEndian.Uint32(f[pos+2:])))
				}
				c.reported = true
				c.initial = nil
			}
		}
	}
	return n, err
}

const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Serve the one HTTPS (type 65) record needed by the client. The resolver
// is h2c on loopback to avoid adding a test CA to the machine's trust store.
func resolver(config []byte) http.HandlerFunc {
	const question = "\x07example\x03com\x00\x00\x41\x00\x01"
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)
	data := []byte{0, 1, 0, 0, 5} // service priority 1, root target, ech key
	data = binary.BigEndian.AppendUint16(data, uint16(len(list)))
	data = append(data, list...)
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || r.Method != "POST" || r.URL.Path != "/dns-query" ||
			r.ProtoMajor != 2 || len(b) < 12+len(question) || string(b[12:12+len(question)]) != question {
			http.Error(w, "expected HTTPS query for example.com", 400)
			return
		}
		result := []byte{b[0], b[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
		result = append(result, question...)
		result = append(result, 0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 120)
		result = binary.BigEndian.AppendUint16(result, uint16(len(data)))
		log.Print("HTTPS query example.com")
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(append(result, data...))
	}
}

// Test an HTTP intermediary retrying a POST and forwarding concurrent
// uploads out of order. Only the test edge buffers bodies in this mode.
type retryTransport struct {
	http.RoundTripper
	held sync.Map
}

func (t *retryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost {
		return t.RoundTripper.RoundTrip(r)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1_000_001))
	r.Body.Close()
	if err != nil || len(body) > 1_000_000 {
		return nil, fmt.Errorf("unexpected packet-up body: %v, %d bytes", err, len(body))
	}
	send := func() (*http.Response, error) {
		req := r.Clone(r.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		return t.RoundTripper.RoundTrip(req)
	}
	if path.Base(r.URL.Path) == "0" {
		first, err := send()
		if err != nil || first.StatusCode != 200 {
			return first, err
		}
		first.Body.Close()
		log.Print("retry first POST")
	} else if len(body) >= 64*1024 {
		// Release the first large POST only after another large POST in
		// the same session has been accepted by the actual origin.
		next := make(chan struct{}, 1)
		previous, loaded := t.held.LoadOrStore(path.Dir(r.URL.Path), next)
		if loaded {
			reply, err := send()
			if err == nil && reply.StatusCode == 200 {
				select {
				case previous.(chan struct{}) <- struct{}{}:
				default:
				}
			}
			return reply, err
		}
		select {
		case <-next:
			log.Print("reordered large POST")
		case <-time.After(time.Second):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return send()
}

func main() {
	if len(os.Args) != 4 && !(len(os.Args) == 5 && os.Args[4] == "--reorder") {
		log.Fatal("expected edge, origin and resolver ports [--reorder]")
	}
	cert, err := tls.LoadX509KeyPair("tls-cert.pem", "tls-key.pem")
	if err != nil {
		log.Fatal(err)
	}
	key, err := os.ReadFile("ech-key.bin")
	if err != nil {
		log.Fatal(err)
	}
	config, err := os.ReadFile("ech-config.bin")
	if err != nil {
		log.Fatal(err)
	}
	listener, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.1", os.Args[1]), &tls.Config{
		Certificates:             []tls.Certificate{cert},
		NextProtos:               []string{"h2"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key}},
	})
	if err != nil {
		log.Fatal(err)
	}

	reverse := httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http", Host: net.JoinHostPort("127.0.0.1", os.Args[2]),
	})
	reverse.Transport = &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: 64}
	if len(os.Args) == 5 {
		reverse.Transport = &retryTransport{RoundTripper: reverse.Transport}
	}
	reverse.FlushInterval = -1
	// TLS is already handled by edgeListener. Let net/http read the HTTP/2
	// preface on the wrapped, decrypted stream.
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	protocols.SetHTTP1(true)
	dns, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", os.Args[3]))
	if err != nil {
		log.Fatal(err)
	}
	resolverServer := &http.Server{Protocols: protocols, ReadHeaderTimeout: 10 * time.Second, Handler: resolver(config)}
	go func() { log.Fatal(resolverServer.Serve(dns)) }()
	server := &http.Server{
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, edgeKey{}, conn.(*edgeConn))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := r.Context().Value(edgeKey{}).(*edgeConn)
			state := c.Conn.(*tls.Conn).ConnectionState()
			if state.ServerName != "example.com" || state.NegotiatedProtocol != "h2" || r.ProtoMajor != 2 || r.Host != "example.com" {
				log.Printf("rejected ech=%v sni=%q proto=%q host=%q", state.ECHAccepted, state.ServerName, r.Proto, r.Host)
				http.Error(w, "unexpected TLS or HTTP settings", 400)
				return
			}
			log.Printf("%s client=%s ech=%v settings=%v ua=%s", r.Method, r.RemoteAddr, state.ECHAccepted, c.settings, r.UserAgent())
			reverse.ServeHTTP(w, r)
		}),
	}
	log.Fatal(server.Serve(edgeListener{listener}))
}
