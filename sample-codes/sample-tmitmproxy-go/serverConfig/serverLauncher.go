package serverConfig

import (
	"crypto/tls"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/addon"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/web"
	"mitmproxy-go/networkManager"
	"os"

	log "github.com/sirupsen/logrus"
)

func LaunchMitmServer(config *Config, certificateAuthority *cert.CertStore) {
	// Switch between regular MITM mode and transparent MITM mode based on flag
	// Note: Tunnel server uses port 442, transparent proxy uses port 443
	var proxyAddr, transparentAddr string
	if config.TransparentMode {
		// Transparent mode: transparent proxy uses config.Addr (typically :443)
		transparentAddr = config.Addr
		proxyAddr = ""
		log.Infof("Starting in TRANSPARENT MITM mode on %s", transparentAddr)
	} else {
		// Regular mode: enable regular proxy, disable transparent proxy on same port
		proxyAddr = config.Addr
		transparentAddr = ""
		log.Infof("Starting in REGULAR MITM mode on %s", proxyAddr)
	}

	opts := &proxy.Options{
		Debug:                       config.Debug,
		Addr:                        proxyAddr,
		TransparentAddr:             transparentAddr,
		StreamLargeBodies:           1024 * 1024 * 5,
		InsecureSkipVerifyTLS:       config.Ssl_insecure,
		CA:                          certificateAuthority,
		ProxyAuthenticationUsername: envConfig.RetrieveAuthConfig().ProxyAuthenticationUsername,
		ProxyAuthenticationPassword: envConfig.RetrieveAuthConfig().ProxyAuthenticationPassword,
	}

	proxyServer, err := proxy.NewProxy(opts)
	if err != nil {
		fmt.Println(err)
	}

	if config.Version {
		fmt.Println("go-mitmproxy: " + proxyServer.Version)
		os.Exit(0)
	}

	log.Infof("go-mitmproxy version %v\n", proxyServer.Version)

	proxyServer.AddAddon(&networkManager.RequestModifier{})
	proxyServer.AddAddon(&networkManager.ResponseModifier{})
	proxyServer.AddAddon(&addon.LogAddon{})
	proxyServer.AddAddon(web.NewWebAddon(config.WebAddr))

	if config.Dump != "" {
		dumper := addon.NewDumperWithFilename(config.Dump, config.DumpLevel)
		proxyServer.AddAddon(dumper)
	}

	if config.MapperDir != "" {
		mapper := addon.NewMapper(config.MapperDir)
		proxyServer.AddAddon(mapper)
	}

	// Start TLS tunnel server on port 442 for authenticated devices
	// Load or generate TLS certificate for tunnel server
	// For testing, you can generate a self-signed certificate:
	// openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes

	certFile := "cert.pem" // Path to your TLS certificate
	keyFile := "key.pem"   // Path to your TLS private key

	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Warnf("[TUNNEL] Failed to load TLS certificate (%s, %s): %v. Tunnel server will not start.", certFile, keyFile, err)
		log.Warnf("[TUNNEL] Generate certificate with: openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes")
		log.Warnf("[TUNNEL] Make sure cert.pem and key.pem are in the working directory")
	} else {
		log.Infof("[TUNNEL] TLS certificate loaded successfully from %s and %s", certFile, keyFile)
		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			// Don't require client certificates - we authenticate via device_id
			ClientAuth: tls.NoClientCert,
		}

		tunnelServer := NewTunnelServer(tlsConfig)
		// Set proxy reference for processing packets BEFORE starting the server
		tunnelServer.SetProxy(proxyServer)
		log.Infof("[TUNNEL] Proxy reference set on tunnel server")
		// Set tunnel server reference on proxy for IP authentication
		proxyServer.SetTunnelServer(tunnelServer)
		log.Infof("[TUNNEL] Tunnel server reference set on proxy for IP authentication")

		// Start connection cleanup goroutine to remove stale connections
		tunnelServer.StartConnectionCleanup()

		go func() {
			log.Infof("[TUNNEL] Attempting to start tunnel server on :442...")
			if err := tunnelServer.Start(":442"); err != nil {
				log.Errorf("[TUNNEL] Failed to start tunnel server: %v", err)
			}
		}()
		// Give the goroutine a moment to start
		// log.Infof will be called from Start() function
	}

	// Handle transparent-only mode: start transparent proxy directly
	if config.TransparentMode {
		// In transparent mode, we need to start the transparent proxy
		// The regular proxy Start() will try to start on :http if Addr is empty
		// So we start the transparent proxy directly and skip the regular server
		// Note: interceptor is not needed for transparent mode as it handles connections directly
		log.Fatal(proxyServer.StartTransparent())
	} else {
		// Regular mode: start normally (includes interceptor for CONNECT method)
		log.Fatal(proxyServer.Start())
	}

}
