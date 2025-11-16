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
	// Tunnel-based approach: All traffic goes through TLS tunnel on port 443
	// Tunnel server receives packets and calls transparent proxy handler directly
	// No need for transparent proxy to listen on a port - it's invoked by tunnel server
	var proxyAddr, transparentAddr string
	if config.TransparentMode {
		// Tunnel mode: Tunnel server listens on port 443, transparent proxy handler is invoked by tunnel
		// Don't set transparentAddr - we don't want transparent proxy to listen on a port
		transparentAddr = "" // Not needed - tunnel server calls transparent proxy handler directly
		proxyAddr = ""
		log.Infof("Starting in TUNNEL MITM mode - tunnel server on :443, transparent proxy handler invoked by tunnel")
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

	// Start TLS tunnel server on port 443 for authenticated devices
	// All traffic (authentication + data packets) goes through this tunnel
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
		// Set tunnel server reference on proxy for tunnel connection handling
		proxyServer.SetTunnelServer(tunnelServer)
		log.Infof("[TUNNEL] Tunnel server reference set on proxy")

		// Start connection cleanup goroutine to remove stale connections
		tunnelServer.StartConnectionCleanup()

		go func() {
			log.Infof("[TUNNEL] Attempting to start tunnel server on :443...")
			if err := tunnelServer.Start(":443"); err != nil {
				log.Errorf("[TUNNEL] Failed to start tunnel server: %v", err)
			}
		}()
		// Give the goroutine a moment to start
		// log.Infof will be called from Start() function
	}

	// Handle tunnel mode: Only tunnel server listens on port 443
	// Transparent proxy handler is invoked by tunnel server, not listening on a port
	if config.TransparentMode {
		// Tunnel mode: Tunnel server handles all traffic on port 443
		// Transparent proxy handler is called by tunnel server via HandleTunnelConnection()
		// We don't need StartTransparent() - it would conflict with tunnel server on port 443
		// Just start the regular proxy (which won't listen on any port since Addr is empty)
		// The tunnel server is already started above and will handle all connections
		log.Infof("[TUNNEL] Tunnel server is handling all traffic on :443")
		log.Infof("[TUNNEL] Transparent proxy handler will be invoked by tunnel server for each flow")
		// Block forever - tunnel server is handling connections
		select {}
	} else {
		// Regular mode: start normally (includes interceptor for CONNECT method)
		log.Fatal(proxyServer.Start())
	}

}
