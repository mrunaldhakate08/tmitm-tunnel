package serverConfig

import (
	"fmt"
	log "github.com/sirupsen/logrus"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/addon"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/web"
	"mitmproxy-go/networkManager"
	"os"
)

func LaunchMitmServer(config *Config, certificateAuthority *cert.CertStore) {
	opts := &proxy.Options{
		Debug:                       config.Debug,
		Addr:                        config.Addr,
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

	log.Fatal(proxyServer.Start())

}
