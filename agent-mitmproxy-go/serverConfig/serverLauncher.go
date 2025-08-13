package serverConfig

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/addon"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/web"
	"agent-mitmproxy-go/networkManager"
	"fmt"
	log "github.com/sirupsen/logrus"
	"os"
)

func LaunchMitmServer(config *Config, certificateAuthority *cert.CertStore) {
	funcName := "func LaunchMitmServer(config *Config, certificateAuthority *cert.CA)"
	opts := &proxy.Options{
		Debug:                       config.Debug,
		Addr:                        config.Addr,
		StreamLargeBodies:           1024 * 1024 * 100000,
		InsecureSkipVerifyTLS:       config.Ssl_insecure,
		CA:                          certificateAuthority,
		ProxyAuthenticationUsername: envConfig.RetrieveAuthConfig().ProxyAuthenticationUsername,
		ProxyAuthenticationPassword: envConfig.RetrieveAuthConfig().ProxyAuthenticationPassword,
	}

	server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/serverLauncher.go", packageName, funcName, map[string]interface{}{
		"Debug-Mode":            config.Debug,
		"Addr":                  config.Addr,
		"StreamLargeBodies":     1024 * 1024 * 100000,
		"InsecureSkipVerifyTLS": config.Ssl_insecure,
	}, "Certificate Authority loaded on mitm server successfuly.")

	proxyServer, err := proxy.NewProxy(opts)
	if err != nil {
		server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/serverLauncher.go", packageName, funcName, map[string]interface{}{
			"Debug-Mode":            config.Debug,
			"Addr":                  config.Addr,
			"StreamLargeBodies":     1024 * 1024 * 100000,
			"InsecureSkipVerifyTLS": config.Ssl_insecure,
		}, err.Error(), "Error occurred in parsing the certificate authority.")
		os.Exit(1)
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

	server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/serverLauncher.go", packageName, funcName, map[string]interface{}{}, "MITM proxy server started successfully.")
}
