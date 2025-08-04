package serverConfig

import (
	"fmt"
	log "github.com/sirupsen/logrus"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/addon"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/web"
	"mitmproxy-go/networkManager"
	"os"
)

func LaunchMitmServer(config *Config, certificateAuthority *cert.CertStore) {
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	logger.Info("Starting MITM server launch process")
	logger.Debug("Server launch details - Debug: %d, Addr: %s, WebAddr: %s, Ssl_insecure: %t", 
		config.Debug, config.Addr, config.WebAddr, config.Ssl_insecure)

	logger.Debug("Creating proxy server options")
	opts := &proxy.Options{
		Debug:                       config.Debug,
		Addr:                        config.Addr,
		StreamLargeBodies:           1024 * 1024 * 100000,
		InsecureSkipVerifyTLS:       config.Ssl_insecure,
		CA:                          certificateAuthority,
		ProxyAuthenticationUsername: envConfig.RetrieveAuthConfig().ProxyAuthenticationUsername,
		ProxyAuthenticationPassword: envConfig.RetrieveAuthConfig().ProxyAuthenticationPassword,
	}
	logger.Debug("Proxy server options created successfully")
	logger.Debug("Proxy options details - Debug: %d, Addr: %s, StreamLargeBodies: %d, InsecureSkipVerifyTLS: %t, AuthUsername: %s, ServerOperationName: %s, ServerOperationsId: %s", 
		opts.Debug, opts.Addr, opts.StreamLargeBodies, opts.InsecureSkipVerifyTLS, opts.ProxyAuthenticationUsername, envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId)

	logger.Info("Creating new proxy server instance")
	proxyServer, err := proxy.NewProxy(opts)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to create proxy server instance")
		logger.Debug("Proxy server creation failed - Debug: %d, Addr: %s, StreamLargeBodies: %d, InsecureSkipVerifyTLS: %t", 
			config.Debug, config.Addr, 1024*1024*100000, config.Ssl_insecure)
		os.Exit(1)
	}
	logger.Debug("Proxy server instance created successfully")

	if config.Version {
		logger.Info("Version flag detected - displaying version and exiting")
		fmt.Println("go-mitmproxy: " + proxyServer.Version)
		logger.Debug("Server version: %s", proxyServer.Version)
		os.Exit(0)
	}

	log.Infof("go-mitmproxy version %v\n", proxyServer.Version)

	logger.Debug("Adding network manager addons to proxy server")
	proxyServer.AddAddon(&networkManager.RequestModifier{})
	logger.Debug("Request modifier addon added successfully")
	
	proxyServer.AddAddon(&networkManager.ResponseModifier{})
	logger.Debug("Response modifier addon added successfully")
	
	proxyServer.AddAddon(&addon.LogAddon{})
	logger.Debug("Log addon added successfully")
	
	proxyServer.AddAddon(web.NewWebAddon(config.WebAddr))
	logger.Debug("Web addon added successfully - WebAddr: %s", config.WebAddr)

	if config.Dump != "" {
		logger.Debug("Dump configuration detected - Filename: %s, Level: %d", config.Dump, config.DumpLevel)
		dumper := addon.NewDumperWithFilename(config.Dump, config.DumpLevel)
		proxyServer.AddAddon(dumper)
		logger.Debug("Dumper addon added successfully")
	}

	if config.MapperDir != "" {
		logger.Debug("Mapper directory configuration detected - MapperDir: %s", config.MapperDir)
		mapper := addon.NewMapper(config.MapperDir)
		proxyServer.AddAddon(mapper)
		logger.Debug("Mapper addon added successfully")
	}

	logger.Info("Starting MITM proxy server")
	logger.Debug("Server startup initiated - Addr: %s, WebAddr: %s", config.Addr, config.WebAddr)
	
	log.Fatal(proxyServer.Start())
	
	logger.Info("MITM proxy server started successfully")
	logger.Debug("Server startup completed - All addons configured and server running, ServerOperationName: %s, ServerOperationsId: %s", envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
}
