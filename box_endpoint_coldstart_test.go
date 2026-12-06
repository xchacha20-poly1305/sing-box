package box_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func generateSelfSignedCertFiles(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)

	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

func allocateFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return uint16(port)
}

func startLocalRuleSetHTTPServer(t *testing.T, tunnelHost string) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/rules.json", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain":["coldstart.example"]}]}`))
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	return fmt.Sprintf("http://%s:%d/rules.json", tunnelHost, port), &hits
}

func TestBoxPreStartThenStartIdempotent(t *testing.T) {
	ctx := include.Context(t.Context())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"providers":[{"type":"inline","tag":"p","outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":9}]}],
		"experimental":{"observability":{"enabled":true}}
	}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()

	require.NoError(t, instance.PreStart())
	require.NoError(t, instance.PreStart())
	require.NoError(t, instance.Start())
	require.NoError(t, instance.Close())
	require.ErrorIs(t, instance.PreStart(), os.ErrClosed)
	require.ErrorIs(t, instance.Start(), os.ErrClosed)

	// Direct Start() without PreStart() also closes cleanly and rejects reuse.
	directCtx := include.Context(t.Context())
	directInstance, err := box.New(box.Options{Context: directCtx, Options: options})
	require.NoError(t, err)
	require.NoError(t, directInstance.Start())
	require.NoError(t, directInstance.Close())
	require.ErrorIs(t, directInstance.Start(), os.ErrClosed)
}

func TestRemoteRuleSetColdStartOverMASQUEEndpoint(t *testing.T) {
	for _, onDemand := range []bool{false, true} {
		name := "eager"
		if onDemand {
			name = "on_demand"
		}
		t.Run(name, func(t *testing.T) {
			ruleSetURL, hits := startLocalRuleSetHTTPServer(t, "10.88.0.1")
			certPath, keyPath := generateSelfSignedCertFiles(t, t.TempDir())
			masquePort := allocateFreeTCPPort(t)

			srvCtx := include.Context(t.Context())
			srvCfg := fmt.Sprintf(`{
				"log":{"disabled":true},
				"outbounds":[{"type":"direct","tag":"direct"}],
				"endpoints":[{
					"type":"masque-server",
					"tag":"mq-srv",
					"listen":"127.0.0.1",
					"listen_port":%d,
					"version":2,
					"address":["10.88.0.1/24"],
					"tls":{
						"enabled":true,
						"certificate_path":%q,
						"key_path":%q
					}
				}]
			}`, masquePort, certPath, keyPath)
			srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
			require.NoError(t, err)
			srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
			require.NoError(t, err)
			require.NoError(t, srvBox.Start())
			defer srvBox.Close()

			cliCtx := include.Context(t.Context())
			cliCfg := fmt.Sprintf(`{
				"log":{"disabled":true},
				"outbounds":[{"type":"direct","tag":"direct"}],
				"endpoints":[{
					"type":"masque-client",
					"tag":"mq-cli",
					"server":"127.0.0.1",
					"server_port":%d,
					"version":2,
					"on_demand":%t,
					"tls":{
						"enabled":true,
						"insecure":true
					}
				}],
				"route":{
					"rule_set":[{
						"tag":"rs-mq",
						"type":"remote",
						"format":"source",
						"url":%q,
						"http_client":{"detour":"mq-cli"}
					}],
					"rules":[{"rule_set":"rs-mq","outbound":"direct"}]
				}
			}`, masquePort, onDemand, ruleSetURL)
			cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
			require.NoError(t, err)
			cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
			require.NoError(t, err)
			defer cliBox.Close()

			require.NoError(t, cliBox.Start())
			require.Equal(t, int32(1), hits.Load())

			rs, loaded := cliBox.Router().RuleSet("rs-mq")
			require.True(t, loaded)
			require.True(t, rs.Match(&adapter.InboundContext{Domain: "coldstart.example"}))

			// For non-on_demand MASQUE, once it has been ready and later
			// disconnects, dialing fails fast instead of waiting 15s.
			if !onDemand {
				require.NoError(t, srvBox.Close())
				ep, ok := cliBox.Outbound().Outbound("mq-cli")
				require.True(t, ok)
				require.Eventually(t, func() bool {
					dialCtx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
					defer cancel()
					start := time.Now()
					conn, dialErr := ep.DialContext(dialCtx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 9))
					if conn != nil {
						_ = conn.Close()
						return false
					}
					return dialErr != nil && time.Since(start) < 250*time.Millisecond
				}, 5*time.Second, 50*time.Millisecond)
			}
		})
	}
}

func TestConcurrentColdStartRuleSetsOverMASQUE(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/rules/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain":["concurrent.example"]}]}`))
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	httpPort := ln.Addr().(*net.TCPAddr).Port

	certPath, keyPath := generateSelfSignedCertFiles(t, t.TempDir())
	masquePort := allocateFreeTCPPort(t)

	srvCtx := include.Context(t.Context())
	srvCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"masque-server",
			"tag":"mq-srv",
			"listen":"127.0.0.1",
			"listen_port":%d,
			"version":2,
			"address":["10.89.0.1/24"],
			"tls":{"enabled":true,"certificate_path":%q,"key_path":%q}
		}]
	}`, masquePort, certPath, keyPath)
	srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
	require.NoError(t, err)
	srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
	require.NoError(t, err)
	require.NoError(t, srvBox.Start())
	defer srvBox.Close()

	cliCtx := include.Context(t.Context())
	cliCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"masque-client",
			"tag":"mq-cli",
			"server":"127.0.0.1",
			"server_port":%d,
			"version":2,
			"tls":{"enabled":true,"insecure":true}
		}],
		"route":{
			"rule_set":[
				{"tag":"rs-1","type":"remote","format":"source","url":"http://10.89.0.1:%d/rules/1","http_client":{"detour":"mq-cli"}},
				{"tag":"rs-2","type":"remote","format":"source","url":"http://10.89.0.1:%d/rules/2","http_client":{"detour":"mq-cli"}},
				{"tag":"rs-3","type":"remote","format":"source","url":"http://10.89.0.1:%d/rules/3","http_client":{"detour":"mq-cli"}},
				{"tag":"rs-4","type":"remote","format":"source","url":"http://10.89.0.1:%d/rules/4","http_client":{"detour":"mq-cli"}},
				{"tag":"rs-5","type":"remote","format":"source","url":"http://10.89.0.1:%d/rules/5","http_client":{"detour":"mq-cli"}}
			]
		}
	}`, masquePort, httpPort, httpPort, httpPort, httpPort, httpPort)
	cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
	require.NoError(t, err)
	cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
	require.NoError(t, err)
	defer cliBox.Close()

	require.NoError(t, cliBox.Start())
	require.Equal(t, int32(5), hits.Load())
}

func TestBoxCloseDuringBlockedCacheFileStartReclaimsDBLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	cfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"experimental":{"cache_file":{"enabled":true,"path":%q}}
	}`, dbPath)

	newBox := func() *box.Box {
		ctx := include.Context(t.Context())
		opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
		require.NoError(t, err)
		instance, err := box.New(box.Options{Context: ctx, Options: opts})
		require.NoError(t, err)
		return instance
	}

	box1 := newBox()
	require.NoError(t, box1.Start())
	defer box1.Close()

	box2 := newBox()
	box2StartErr := make(chan error, 1)
	go func() {
		box2StartErr <- box2.Start()
	}()

	// Give box2 time to enter CacheFile.Start -> bbolt.Open() while box1 holds the lock.
	time.Sleep(150 * time.Millisecond)

	// Closing box2 directly must not deadlock waiting for box1's DB lock.
	box2CloseErr := make(chan error, 1)
	go func() {
		box2CloseErr <- box2.Close()
	}()
	select {
	case err := <-box2CloseErr:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("box2.Close deadlocked while box2.Start was blocked in bbolt.Open")
	}

	// Release box1's DB lock so box2's bbolt.Open completes after box2 was already closed.
	require.NoError(t, box1.Close())

	select {
	case err := <-box2StartErr:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("box2.Start did not exit after box1 released DB lock")
	}

	// box2 must have reclaimed its late-opened DB handle so box3 opens immediately.
	box3 := newBox()
	defer box3.Close()
	box3StartErr := make(chan error, 1)
	go func() {
		box3StartErr <- box3.Start()
	}()
	select {
	case err := <-box3StartErr:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("box3.Start blocked on leaked cache.db file lock from closed box2")
	}
}

func TestRemoteRuleSetBoxCloseCancelsInitialFetch(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*box.Box) error
	}{
		{name: "pre_start", run: (*box.Box).PreStart},
		{name: "start", run: (*box.Box).Start},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requestStarted := make(chan struct{}, 1)
			serverRelease := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case requestStarted <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-serverRelease:
				}
			}))
			defer func() {
				close(serverRelease)
				server.Close()
			}()

			ctx := include.Context(t.Context())
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(`{
				"log":{"disabled":true},
				"outbounds":[{"type":"direct","tag":"direct"}],
				"route":{
					"rule_set":[{
						"tag":"rs-hang",
						"type":"remote",
						"format":"source",
						"url":%q
					}]
				}
			}`, server.URL)))
			require.NoError(t, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			require.NoError(t, err)

			startErrCh := make(chan error, 1)
			go func() {
				startErrCh <- tc.run(instance)
			}()

			select {
			case <-requestStarted:
			case err := <-startErrCh:
				t.Fatalf("startup exited before remote rule-set fetch began: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for remote rule-set fetch request")
			}

			closeErrCh := make(chan error, 1)
			go func() {
				closeErrCh <- instance.Close()
			}()

			select {
			case closeErr := <-closeErrCh:
				require.NoError(t, closeErr)
			case <-time.After(2 * time.Second):
				t.Fatal("Box.Close blocked waiting for in-flight initial remote rule-set fetch")
			}

			select {
			case startErr := <-startErrCh:
				require.Error(t, startErr)
			case <-time.After(2 * time.Second):
				t.Fatal("Box startup did not abort after direct Box.Close")
			}
		})
	}
}
