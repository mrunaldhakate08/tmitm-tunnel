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

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: transport}
	logger.Debug("HTTP client configured with SSL verification disabled creating http request")

	apiReq, err := http.NewRequest("POST", url, bytes.NewBuffer(payload))
	if err != nil {
		logger.Error("Failed to create HTTP POST request- Error: %s", err)
		return nil
	}
	logger.Debug("HTTP POST request created successfully - Request: %v  Setting request headers: %+v", apiReq, headers)

	for header, value := range headers {
		headerName := fmt.Sprintf("%v", header)
		headerValue := fmt.Sprintf("%v", value)
		apiReq.Header.Set(headerName, headerValue)
		logger.Debug("Set header - Name: %s, Value: %s", headerName, headerValue)
	}

	logger.Debug("Making HTTP POST request to: %s, Payload: %s, Headers: %+v", url, string(payload), headers)
	
	apiResp, err := client.Do(apiReq)
	if err != nil {
		logger.Error("Failed to execute HTTP POST request - Error: %s", err)
		return nil
	}

	defer apiResp.Body.Close()

	logger.Debug("Response details - Status: %s, StatusCode: %d, Response headers: %+v", apiResp.Status, apiResp.StatusCode, apiResp.Header)

	// Read the response apiRespBody
	apiRespBody, err := ioutil.ReadAll(apiResp.Body)
	if err != nil {
		logger.Error("Failed to read response body - Error: %s", err)
		return nil
	}
	
	logger.Info("HTTP POST request completed successfully")

	return apiRespBody
}
