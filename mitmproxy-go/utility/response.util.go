package utility

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"strconv"
	"strings"

	"github.com/google/brotli/go/cbrotli"
)

func DecodeResponseBody(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) ([]byte, error) {
	logger := flow.Log
	logger.Info("Starting response body decoding, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response details - URL: %s, Content-Encoding: %s, Content-Length: %d",
		flow.Request.URL.String(),
		headerInfo.ContentEncoding,
		headerInfo.ContentLength)

	contentEncoding := headerInfo.ContentEncoding

	//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "DecodeResponseBody(response *http.Response, headerInfo *model.HeaderInfo) ([]byte, error)", "Decoding and Decompressing response body to body bytes.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), "No Error found!!!")

	switch contentEncoding {
	case "br":
		logger.Debug("Using Brotli decompression")

		reader := cbrotli.NewReader(bytes.NewReader(flow.Response.Body))
		defer reader.Close()
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			logger.Error("Brotli decompression failed - Error: %s", err)
			return nil, err
		}
		logger.Debug("Brotli decompression successful - Decompressed Response Body Contains: %t", responseBytes != nil)
		logger.Info("Response body decoded successfully using Brotli, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		return responseBytes, nil
	case "gzip", "deflate":
		logger.Debug("Using Gzip/Deflate decompression")

		reader, err := gzip.NewReader(bytes.NewReader(flow.Response.Body))
		if err != nil {
			logger.Error("Gzip/Deflate reader creation failed - Error: %s", err)
			return nil, err
		}
		defer reader.Close()
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			logger.Error("Gzip/Deflate decompression failed - Error: %s", err)
		}
		logger.Debug("Gzip/Deflate decompression successful - Decompressed Response Body Contains: %t", responseBytes != nil)
		logger.Info("Response body decoded successfully using Gzip/Deflate, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		return responseBytes, nil
	default:
		logger.Debug("No compression detected - Reading raw response body")

		responseBytes, err := io.ReadAll(bytes.NewReader(flow.Response.Body))
		if err != nil {
			logger.Error("Raw response body reading failed - Error: %s", err)
			return nil, err
		}
		logger.Debug("Raw response body read successfully - Response body contains: %t", string(responseBytes) != "")
		logger.Info("Response body decoded successfully (no compression), IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		return responseBytes, nil
	}
}

func ReEncodeResponseBody(flow *proxy.Flow, responseBytes []byte, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting response body re-encoding, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Re-encoding details - URL: %s, Content-Encoding: %s, Response Body Exists: %t",
		flow.Request.URL.String(),
		headerInfo.ContentEncoding,
		responseBytes != nil)

	contentEncoding := headerInfo.ContentEncoding

	logger.Debug("Processing content encoding: %s", contentEncoding)
	switch contentEncoding {
	case "br", "gzip", "deflate":
		logger.Debug("Using Brotli encoding for response body")

		encodedBytes, err := cbrotli.Encode(responseBytes, cbrotli.WriterOptions{})
		if err != nil {
			logger.Error("Brotli encoding failed - Error: %s", err)
			return
		}
		flow.Response.Header.Set("Content-Encoding", "br")

		logger.Debug("Updating response body - Encoded Response Body Contains: %t, Content-Encoding: %s", encodedBytes != nil, headerInfo.ContentEncoding)
		UpdateResponseBody(flow, encodedBytes, headerInfo.ContentLength, uuid, rcuid)
	default:
		logger.Info("No encoding required - Using raw response bytes, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

		logger.Debug("Updating response body - Response body contains: %t, Content-Encoding: %s", responseBytes != nil, headerInfo.ContentEncoding)
		UpdateResponseBody(flow, responseBytes, headerInfo.ContentLength, uuid, rcuid)
	}
}

func UpdateResponseBody(flow *proxy.Flow, encodedBytes []byte, contentLength *int64, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Updating response body, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Updating response body - URL: %s, New body Exists: %t",
		flow.Request.URL.String(), encodedBytes != nil)

	flow.Response.Body = encodedBytes
	*contentLength = int64(len(encodedBytes))
}

func UpdateContentLength(flow *proxy.Flow, contentLength *int64, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Updating content length header, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	if *contentLength > 0 {
		flow.Response.Header.Set("content-length", strconv.FormatInt(*contentLength, 10))
		logger.Debug("Content length header updated successfully: %d", *contentLength)
	}
}

func GetApplicationNonce(flow *proxy.Flow, casbApp string, uuid string, rcuid string) string {
	logger := flow.Log
	logger.Info("Starting application nonce extraction, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Nonce extraction details - CASB App: %s, URL: %s, Host: %s",
		casbApp, flow.Request.URL.String(), flow.Request.URL.Host)

	nonce := ""
	switch casbApp {
	case "office365":
		var office365HostsForNonceExtraction = []string{
			"outlook.office.com",
			"teams.microsoft.com",
			"officeapps.live.com",
		}
		inOffice365HostsExtractionList := func(urlHost string) bool {
			for _, hostPattern := range office365HostsForNonceExtraction {
				if strings.Contains(urlHost, hostPattern) {
					return true
				}
			}
			return false
		}

		url := flow.Request.URL
		if strings.Contains(url.Host, ".sharepoint.com") &&
			(strings.HasPrefix(url.Path, "/:p:/") ||
				strings.HasPrefix(url.Path, "/:w:/") ||
				strings.HasPrefix(url.Path, "/:x:/")) {
			nonce = flow.Response.Header.Get("Request-Id")
			fmt.Println("nonce", nonce)
		} else if inOffice365HostsExtractionList(url.Host) {
			nonce = extractNonceFromCSP(flow, uuid, rcuid)
		}
	case "google", "atlassian":
		nonce = extractNonceFromCSP(flow, uuid, rcuid)
	default:
		nonce = extractNonceFromCSP(flow, uuid, rcuid)
	}

	logger.Info("Application nonce extracted successfully, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Extracted nonce for application: %s, Nonce: %s", casbApp, nonce)
	return nonce
}

func extractNonceFromCSP(flow *proxy.Flow, uuid string, rcuid string) string {
	logger := flow.Log
	logger.Info("Extracting nonce from Content Security Policy headers, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	contentSecurityPolicy := flow.Response.Header.Values("content-security-policy")
	logger.Debug("Found CSP headers: %+v", contentSecurityPolicy)

	for _, csp := range contentSecurityPolicy {
		logger.Debug("Processing CSP header: %s", csp)
		parts := strings.Split(csp, " ")

		for _, part := range parts {
			if strings.HasPrefix(part, "'nonce-") {
				nonce := strings.TrimPrefix(part, "'nonce-")
				nonce = strings.Trim(nonce, "'")
				logger.Debug("Nonce found in CSP part: %s", nonce)
				return nonce
			}
		}
	}
	logger.Info("No nonce found in CSP headers, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return ""
}
