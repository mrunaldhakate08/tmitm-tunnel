package serverHealthCheckHandlers

import (
	"agent-mitmproxy-go/envConfig"
	"encoding/json"
	"fmt"
	"net/http"

	log "github.com/sirupsen/logrus"
)

func StartHealthCheckService() {

	handler := http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		// Handle the /agent/version endpoint
		if request.URL.Path == "/agent/version" {
			responseWriter.Header().Set("Content-Type", "application/json")
			var version string
			if envConfig.RetrieveServerConfig().Version == "" {
				version = "unknown"
			} else {
				version = envConfig.RetrieveServerConfig().Version
			}
			response := map[string]string{
				"version": version,
			}

			if err := json.NewEncoder(responseWriter).Encode(response); err != nil {
				log.Error("Failed to write JSON response: ", err)
			}
			return
		}

		responseWriter.WriteHeader(http.StatusOK)
		fmt.Fprint(responseWriter, "Successful")

	})

	// Starting the healthcheck service with the custom handler
	err := http.ListenAndServe(envConfig.RetrieveServerConfig().HealthCheckServicePort, handler)
	if err != nil {
		log.Fatal(err)
	}
}
