package serverHealthCheckHandlers

import (
	"encoding/json"
	"fmt"
	"io"
	"mitmproxy-go/envConfig"
	"net/http"

	log "github.com/sirupsen/logrus"
)

func StartHealthCheckService() {

	handler := http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/aws-lb/healthcheck":
			responseWriter.WriteHeader(http.StatusOK)
			fmt.Fprint(responseWriter, "Successful")

		case "/api/logging":
			if request.Method == "GET" {
				loggingConfig := envConfig.RetrieveLoggingConfig()
				responseWriter.Header().Set("Content-Type", "application/json")
				json.NewEncoder(responseWriter).Encode(loggingConfig)
			}

		case "/update-logging":
			var input struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			}

			// Read and decode the JSON body
			body, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(responseWriter, "Invalid request body", http.StatusBadRequest)
				return
			}
			defer request.Body.Close()

			if err := json.Unmarshal(body, &input); err != nil {
				http.Error(responseWriter, "Invalid JSON format", http.StatusBadRequest)
				return
			}

			key := input.Key
			value := input.Value

			// Validate input
			if key == "" || value == "" {
				http.Error(responseWriter, "Key or value cannot be empty", http.StatusBadRequest)
				return
			}

			// Call the update function and retrieve the result message
			result := envConfig.UpdateLoggingConfig(key, value)

			// Send result message back to the user
			responseWriter.Header().Set("Content-Type", "text/plain")
			responseWriter.Write([]byte(result))

		case "/":
			http.ServeFile(responseWriter, request, "./static/index.html")
		default:
			http.NotFound(responseWriter, request)
		}
	})

	// Starting the healthcheck service with the custom handler
	err := http.ListenAndServe(envConfig.RetrieveServerConfig().HealthCheckServicePort, handler)
	if err != nil {
		log.Fatal(err)
	}
}
