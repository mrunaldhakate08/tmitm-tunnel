package httpUtility

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io/ioutil"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
)

func PostRequest(url string, payload []byte, headers map[interface{}]interface{}) []byte {
	logger.Info("Starting HTTP POST request")
	logger.Debug("POST request details - URL: %s, Payload: %s, Headers: %+v", url, string(payload), headers)

	logger.Debug("Setting up HTTP client with TLS configuration")
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: transport}
	logger.Debug("HTTP client configured with SSL verification disabled")

	logger.Debug("Creating HTTP POST request")
	apiReq, err := http.NewRequest("POST", url, bytes.NewBuffer(payload))
	if err != nil {
		logger.Debug("Failed to create HTTP POST request for URL: %s", url)
		logger.ErrorWithErr(err, "Failed to create HTTP POST request for URL: %s", url)
		return nil
	}
	logger.Debug("HTTP POST request created successfully")

	logger.Debug("Setting request headers %+v", headers)
	for header, value := range headers {
		headerName := fmt.Sprintf("%v", header)
		headerValue := fmt.Sprintf("%v", value)
		apiReq.Header.Set(headerName, headerValue)
		logger.Debug("Set header - Name: %s, Value: %s", headerName, headerValue)
	}

	logger.Info("Executing HTTP POST request")
	logger.Debug("Making HTTP POST request to: %s, Payload: %s, Headers: %+v", url, string(payload), headers)
	
	apiResp, err := client.Do(apiReq)
	if err != nil {
		logger.Debug("Failed to execute HTTP POST request to URL: %s", url)
		logger.ErrorWithErr(err, "Failed to execute HTTP POST request to URL: %s", url)
		return nil
	}

	defer apiResp.Body.Close()

	logger.Debug("HTTP POST request executed successfully")
	logger.Debug("Response details - Status: %s, StatusCode: %d, Response headers: %+v", apiResp.Status, apiResp.StatusCode, apiResp.Header)

	// Read the response apiRespBody
	logger.Debug("Reading response body- %+v", apiResp.Body)
	apiRespBody, err := ioutil.ReadAll(apiResp.Body)
	if err != nil {
		logger.Debug("Failed to read response body for URL: %s", url)
		logger.ErrorWithErr(err, "Failed to read response body for URL: %s", url)
		return nil
	}
	
	logger.Debug("Response body read successfully - Response body: %s", string(apiRespBody))
	logger.Info("HTTP POST request completed successfully")

	return apiRespBody
}
