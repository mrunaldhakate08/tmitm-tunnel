package httpUtility

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

var (
	defaultClient     *http.Client
	defaultClientOnce sync.Once
)

func getDefaultClient() *http.Client {
	defaultClientOnce.Do(func() {
		defaultClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
			Timeout: 30 * time.Second,
		}
	})
	return defaultClient
}

// GetRequest sends a GET request with the given URL, query parameters, and headers
func GetRequest(urlStr string, query map[interface{}]interface{}, headers map[interface{}]interface{}) ([]byte, error) {
	if urlStr == "" {
		return nil, fmt.Errorf("URL is empty")
	}

	client := getDefaultClient()

	// Prepare the query string
	values := url.Values{}
	for key, value := range query {
		values.Add(fmt.Sprintf("%v", key), fmt.Sprintf("%v", value))
	}

	// Construct the full URL with query parameters
	fullURL := urlStr + "?" + values.Encode()

	// Create the request
	apiReq, err := http.NewRequest("GET", fullURL, nil)
	if err != nil {
		return nil, fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	for header, value := range headers {
		apiReq.Header.Set(fmt.Sprintf("%v", header), fmt.Sprintf("%v", value))
	}

	// Perform the request
	apiResp, err := client.Do(apiReq)
	if err != nil {
		return nil, fmt.Errorf("error making GET request: %v", err)
	}
	defer apiResp.Body.Close()

	// Read the response body
	apiRespBody, err := io.ReadAll(apiResp.Body)
	if err != nil {
		return nil, fmt.Errorf("error reading response body: %v", err)
	}

	return apiRespBody, nil
}
