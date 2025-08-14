package serverConfig

import (
	"flag"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/serverConfig"
	packageName = "serverConfig"
)

type Config struct {
	Debug        int
	Version      bool
	CertPath     string
	Addr         string
	WebAddr      string
	Ssl_insecure bool
	Dump         string // Dump filename
	DumpLevel    int    // Dump level
	MapperDir    string
}

func LoadServerConfig() *Config {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting server configuration loading")
	logger.Debug("Server config loading details - FilePath: %s, PackageName: %s", filePath, packageName)
	
	config := new(Config)
	logger.Info("Created new server configuration instance now setting up command line flags")

	flag.IntVar(&config.Debug, "debug", 0, "debug mode: 1 - print debug log, 2 - show debug from")
	
	flag.BoolVar(&config.Version, "version", false, "show version")
	
	flag.StringVar(&config.Addr, "addr", envConfig.RetrieveServerConfig().TcpPort, "proxy listen addr")
	
	flag.StringVar(&config.WebAddr, "web_addr", envConfig.RetrieveServerConfig().WebsocketPort, "web interface listen addr")
	
	flag.BoolVar(&config.Ssl_insecure, "ssl_insecure", true, "not verify upstream server SSL/TLS certificates.")
	
	flag.StringVar(&config.Dump, "dump", "", "dump filename")
	
	flag.IntVar(&config.DumpLevel, "dump_level", 1, "dump level: 0 - header, 1 - header + body")
	
	flag.StringVar(&config.MapperDir, "mapper_dir", "", "mapper files dirpath")
	
	flag.StringVar(&config.CertPath, "cert_path", envConfig.RetrieveCertConfig().CertificateAuthorityPath, "path of generate cert files")

	logger.Info("Parsing command line flags")
	flag.Parse()

	logger.Info("Server configuration loaded successfully")
	logger.Debug("Final server configuration - Debug: %d, Version: %t, Addr: %s, WebAddr: %s, Ssl_insecure: %t, Dump: %s, DumpLevel: %d, MapperDir: %s, ServerOperationName: %s, ServerOperationsId: %s", 
		config.Debug, config.Version, config.Addr, config.WebAddr, config.Ssl_insecure, config.Dump, config.DumpLevel, config.MapperDir, envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId)

	return config
}
