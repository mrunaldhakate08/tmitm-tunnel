package serverHealthCheckHandlers

import (
	"fmt"
	log "github.com/sirupsen/logrus"
	"mitmproxy-go/envConfig"
	"net/http"
)

func StartHealthCheckService() {
	handler := http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/aws-lb/healthcheck" {
			// Send a 200 response for all health check requests
			responseWriter.WriteHeader(http.StatusOK) // Set the status code first
			fmt.Fprint(responseWriter, "Successful")
			return
		}
		// Handle other routes here (optional)
		http.NotFound(responseWriter, request)
	})

	// Starting the healthcheck service with the custom handler
	err := http.ListenAndServe(envConfig.RetrieveServerConfig().HealthCheckServicePort, handler)
	if err != nil {
		log.Fatal(err)
	}
}
