package access_log_stream

import (
	"agent-mitmproxy-go/serverConfig"
	log "github.com/sirupsen/logrus"
	rawLog "log"
	"os"
)

func InitializeLiveLogStream(config *serverConfig.Config) {
	if config.Debug > 0 {
		rawLog.SetFlags(rawLog.LstdFlags | rawLog.Lshortfile)
		log.SetLevel(log.DebugLevel)
	} else {
		log.SetLevel(log.InfoLevel)
	}
	if config.Debug == 2 {
		log.SetReportCaller(true)
	}
	log.SetOutput(os.Stdout)
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp: true,
	})
}
