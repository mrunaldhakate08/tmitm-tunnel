package httpUtility

import (
	"crypto/tls"
	"fmt"
	"io"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
	"net/url"
)

// GetRequest sends a GET request with the given URL, query parameters, and headers
func GetRequest(urlStr string, query map[interface{}]interface{}, headers map[interface{}]interface{}) ([]byte, error) {
	logger.Info("Starting HTTP GET request")
	logger.Debug("GET request details - URL: %s, Query: %+v, Headers: %+v", urlStr, query, headers)
	
	if urlStr == "" {
		logger.Debug("URL is empty - cannot proceed with GET request")
		return nil, fmt.Errorf("URL is empty")
	}

	logger.Debug("Setting up HTTP client with TLS configuration")
	// Set up a custom HTTP client that skips SSL verification (for testing purposes)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	logger.Debug("HTTP client configured with SSL verification disabled")

	// Prepare the query string
	logger.Debug("Processing query parameters %+v", query)
	values := url.Values{}
	for key, value := range query {
		values.Add(fmt.Sprintf("%v", key), fmt.Sprintf("%v", value))
		logger.Debug("Added query parameter - Key: %s, Value: %s", fmt.Sprintf("%v", key), fmt.Sprintf("%v", value))
	}

	// Construct the full URL with query parameters
	fullURL := urlStr + "?" + values.Encode()
	logger.Debug("Constructed full URL: %s", fullURL)

	// Create the request
	logger.Debug("Creating HTTP GET request")
	apiReq, err := http.NewRequest("GET", fullURL, nil)
	if err != nil {
		logger.Debug("Failed to create HTTP GET request for URL: %s", urlStr)
		logger.ErrorWithErr(err, "Failed to create HTTP GET request for URL: %s", urlStr)
		return nil, fmt.Errorf("error creating request: %v", err)
	}
	logger.Debug("HTTP GET request created successfully")

	// Set headers
	logger.Debug("Setting request headers %+v", headers)
	for header, value := range headers {
		apiReq.Header.Set(fmt.Sprintf("%v", header), fmt.Sprintf("%v", value))
		logger.Debug("Set header - Name: %s, Value: %s", fmt.Sprintf("%v", header), fmt.Sprintf("%v", value))
	}

	// Perform the request
	logger.Info("Executing HTTP GET request")
	logger.Debug("Making HTTP GET request to: %s", fullURL)
	apiResp, err := client.Do(apiReq)
	if err != nil {
		logger.Debug("Failed to execute HTTP GET request to URL: %s", urlStr)
		logger.ErrorWithErr(err, "Failed to execute HTTP GET request to URL: %s", urlStr)
		return nil, fmt.Errorf("error making GET request: %v", err)
	}
	defer apiResp.Body.Close()
	
	logger.Debug("HTTP GET request executed successfully")
	logger.Debug("Response details - Status: %s, StatusCode: %d, Response headers: %+v", apiResp.Status, apiResp.StatusCode, apiResp.Header)

	// Read the response body
	logger.Debug("Reading response body- %+v", apiResp.Body)
	apiRespBody, err := io.ReadAll(apiResp.Body)
	if err != nil {
		logger.Debug("Failed to read response body for URL: %s", urlStr)
		logger.ErrorWithErr(err, "Failed to read response body for URL: %s", urlStr)
		return nil, fmt.Errorf("error reading response body: %v", err)
	}
	
	logger.Debug("Response body read successfully - Response body: %s", string(apiRespBody))
	logger.Info("HTTP GET request completed successfully")

	return apiRespBody, nil
}
