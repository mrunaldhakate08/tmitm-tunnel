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

		case "/get-logger-config":
			if request.Method == "GET" {
				loggerConfiguration := envConfig.RetrieveLoggerConfiguration()
				responseWriter.Header().Set("Content-Type", "application/json")
				json.NewEncoder(responseWriter).Encode(loggerConfiguration)
			}

		case "/update-logger-config":
			if request.Method == "POST" {
				var input struct {
					Key   string `json:"key"`
					Value string `json:"value"`
				}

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

				if key == "" || value == "" {
					http.Error(responseWriter, "Key or value cannot be empty", http.StatusBadRequest)
					return
				}

				result := envConfig.UpdateLoggerConfig(key, value)

				responseWriter.Header().Set("Content-Type", "text/plain")
				responseWriter.Write([]byte(result))
			}

		case "/update-all-logger-config":
			if request.Method == "POST" {
				var input struct {
					Enable bool `json:"enable"`
				}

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

				valueStr := "false"
				if input.Enable {
					valueStr = "true"
				}

				loggerFields := []string{
					"enableDebugLevel",
					"enableInfoLevel",
					"enableWarningLevel",
					"enableErrorLevel",
					"enableConsoleLogging",
					"colorOutput",
				}

				var results []string
				for _, field := range loggerFields {
					result := envConfig.UpdateLoggerConfig(field, valueStr)
					results = append(results, result)
				}

				responseWriter.Header().Set("Content-Type", "application/json")
				json.NewEncoder(responseWriter).Encode(map[string]interface{}{
					"success": true,
					"message": fmt.Sprintf("All logger configuration set to %s", valueStr),
					"results": results,
				})
			}
		case "/":
			http.ServeFile(responseWriter, request, "./static/index.html")
		default:
			http.NotFound(responseWriter, request)
		}
	})

	err := http.ListenAndServe(envConfig.RetrieveServerConfig().HealthCheckServicePort, handler)
	if err != nil {
		log.Fatal(err)
	}
}
