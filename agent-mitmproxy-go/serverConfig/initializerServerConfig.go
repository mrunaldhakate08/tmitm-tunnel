package serverConfig

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/utility"
	"flag"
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
	funcName := "func LoadServerConfig() *Config"
	config := new(Config)

	flag.IntVar(&config.Debug, "debug", 0, "debug mode: 1 - print debug log, 2 - show debug from")
	flag.BoolVar(&config.Version, "version", false, "show version")
	flag.StringVar(&config.Addr, "addr", envConfig.RetrieveServerConfig().TcpPort, "proxy listen addr")
	flag.StringVar(&config.WebAddr, "web_addr", envConfig.RetrieveServerConfig().WebsocketPort, "web interface listen addr")
	flag.BoolVar(&config.Ssl_insecure, "ssl_insecure", true, "not verify upstream server SSL/TLS certificates.")
	flag.StringVar(&config.Dump, "dump", "", "dump filename")
	flag.IntVar(&config.DumpLevel, "dump_level", 1, "dump level: 0 - header, 1 - header + body")
	flag.StringVar(&config.MapperDir, "mapper_dir", "", "mapper files dirpath")
	flag.StringVar(&config.CertPath, "cert_path", envConfig.RetrieveCertConfig().CertificateAuthorityPath, "path of generate cert files")
	flag.Parse()

	server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/initializeServerConfig.go", packageName, funcName, map[string]interface{}{
		"server-config": config,
	}, "Certificate Authority loaded on mitm server successfuly.")

	return config
}
