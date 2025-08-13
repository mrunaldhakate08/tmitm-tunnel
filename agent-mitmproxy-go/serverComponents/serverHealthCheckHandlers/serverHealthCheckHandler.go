package serverHealthCheckHandlers

import (
	"agent-mitmproxy-go/envConfig"
	"fmt"
	"net/http"

	log "github.com/sirupsen/logrus"
)

func StartHealthCheckService() {

	handler := http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.WriteHeader(http.StatusOK)
		fmt.Fprint(responseWriter, "Successful")

	})

	// Starting the healthcheck service with the custom handler
	err := http.ListenAndServe(envConfig.RetrieveServerConfig().HealthCheckServicePort, handler)
	if err != nil {
		log.Fatal(err)
	}
}
