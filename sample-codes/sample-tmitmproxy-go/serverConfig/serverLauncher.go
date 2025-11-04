package serverConfig

import (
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
	// Both modes use the same port (config.Addr)
	var proxyAddr, transparentAddr string
	if config.TransparentMode {
		// Transparent mode: disable regular proxy, enable transparent proxy on same port
		proxyAddr = ""
		transparentAddr = config.Addr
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
