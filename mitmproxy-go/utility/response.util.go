package utility

import (
	"bytes"
	"compress/gzip"
	"io"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"strconv"
	"strings"

	"github.com/google/brotli/go/cbrotli"
)

func DecodeResponseBody(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) ([]byte, error) {
	logger.SetRequestID(uuid)
	
	logger.Info("Starting response body decoding")
	logger.Debug("Response details - URL: %s, Content-Encoding: %s, Content-Length: %d", 
		flow.Request.URL.String(), 
		headerInfo.ContentEncoding, 
		headerInfo.ContentLength)
	
	contentEncoding := headerInfo.ContentEncoding
	logger.Debug("Processing content encoding: %s", contentEncoding)

	switch contentEncoding {
	case "br":
		logger.Info("Using Brotli decompression")
		logger.Debug("Response body: %s", string(flow.Response.Body))

		reader := cbrotli.NewReader(bytes.NewReader(flow.Response.Body))
		defer reader.Close()
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			logger.Debug("Brotli decompression failed for URL: %s", flow.Request.URL.String())
			logger.ErrorWithErr(err, "Brotli decompression failed for URL: %s", flow.Request.URL.String())
			return nil, err
		}
		logger.Debug("Brotli decompression successful - Original size: %d bytes, Decompressed size: %d bytes", 
			len(flow.Response.Body), len(responseBytes))
		logger.Info("Response body decoded successfully using Brotli")
		return responseBytes, nil
		
	case "gzip", "deflate":
		logger.Info("Using Gzip/Deflate decompression")
		logger.Debug("Response body: %s", string(flow.Response.Body))

		reader, err := gzip.NewReader(bytes.NewReader(flow.Response.Body))
		if err != nil {
			logger.Debug("Gzip/Deflate reader creation failed for URL: %s", flow.Request.URL.String())
			logger.ErrorWithErr(err, "Gzip/Deflate reader creation failed for URL: %s", flow.Request.URL.String())
			return nil, err
		}
		defer reader.Close()
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			logger.Debug("Gzip/Deflate decompression failed for URL: %s", flow.Request.URL.String())
			logger.ErrorWithErr(err, "Gzip/Deflate decompression failed for URL: %s", flow.Request.URL.String())
			return nil, err
		}
		logger.Debug("Gzip/Deflate decompression successful - Original size: %d bytes, Decompressed size: %d bytes", 
			len(flow.Response.Body), len(responseBytes))
		logger.Info("Response body decoded successfully using Gzip/Deflate")
		return responseBytes, nil

	default:
		logger.Info("No compression detected - Reading raw response body")
		logger.Debug("Response body: %s", string(flow.Response.Body))

		responseBytes, err := io.ReadAll(bytes.NewReader(flow.Response.Body))
		if err != nil {
			logger.Debug("Raw response body reading failed for URL: %s", flow.Request.URL.String())
			logger.ErrorWithErr(err, "Raw response body reading failed for URL: %s", flow.Request.URL.String())
			return nil, err
		}
		logger.Debug("Raw response body read successfully - Response body: %s", string(responseBytes))
		logger.Info("Response body decoded successfully (no compression)")
		return responseBytes, nil
	}
}

func ReEncodeResponseBody(flow *proxy.Flow, responseBytes []byte, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	
	logger.Info("Starting response body re-encoding")
	logger.Debug("Re-encoding details - URL: %s, Content-Encoding: %s, Response size: %d bytes", 
		flow.Request.URL.String(), 
		headerInfo.ContentEncoding, 
		len(responseBytes))
	
	contentEncoding := headerInfo.ContentEncoding

	switch contentEncoding {
	case "br", "gzip", "deflate":
		logger.Info("Using Brotli encoding for response body")
		logger.Debug("Response body: %s", string(responseBytes))

		encodedBytes, err := cbrotli.Encode(responseBytes, cbrotli.WriterOptions{})
		if err != nil {
			logger.Debug("Brotli encoding failed for URL: %s", flow.Request.URL.String())
			logger.ErrorWithErr(err, "Brotli encoding failed for URL: %s", flow.Request.URL.String())
			return
		}
		flow.Response.Header.Set("Content-Encoding", "br")
		logger.Debug("Brotli encoding successful - Original size: %d bytes, Encoded size: %d bytes", 
			len(responseBytes), len(encodedBytes))
		
		logger.Debug("Updating response body - Response body: %s, Content-Encoding: %s", string(encodedBytes), headerInfo.ContentEncoding)
		UpdateResponseBody(flow, encodedBytes, headerInfo.ContentLength, uuid, rcuid)
		logger.Info("Response body re-encoded successfully using Brotli")
		
	default:
		logger.Info("No encoding required - Using raw response bytes")

		logger.Debug("Updating response body - Response body: %s, Content-Encoding: %s", string(responseBytes), headerInfo.ContentEncoding)
		UpdateResponseBody(flow, responseBytes, headerInfo.ContentLength, uuid, rcuid)
		logger.Info("Response body updated successfully (no encoding)")
	}
}

func UpdateResponseBody(flow *proxy.Flow, encodedBytes []byte, contentLength *int64, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Updating response body")
	logger.Debug("Updating response body - URL: %s, New body: %s",
		flow.Request.URL.String(), string(encodedBytes))
	
	flow.Response.Body = encodedBytes
	*contentLength = int64(len(encodedBytes))
	
	logger.Info("Response body updated successfully")
	logger.Debug("Response body updated successfully - Content length: %d", *contentLength)
}

func UpdateContentLength(flow *proxy.Flow, contentLength *int64, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Updating content length header")

	if *contentLength > 0 {
		logger.Debug("Updating content length header - URL: %s, Content length: %d", 
			flow.Request.URL.String(), *contentLength)
		
		flow.Response.Header.Set("content-length", strconv.FormatInt(*contentLength, 10))
		logger.Debug("Content length header updated successfully: %d", *contentLength)
	} else {
		logger.Debug("Content length is 0 or negative - Skipping header update for URL: %s", flow.Request.URL.String())
	}
}

func GetApplicationNonce(flow *proxy.Flow, casbApp string, uuid string, rcuid string) string {
	logger.SetRequestID(uuid)
	
	logger.Info("Starting application nonce extraction")
	logger.Debug("Nonce extraction details - CASB App: %s, URL: %s, Host: %s", 
		casbApp, flow.Request.URL.String(), flow.Request.URL.Host)
	
	nonce := ""
	switch casbApp {
	case "office365":
		logger.Debug("Processing Office365 nonce extraction")
		var office365HostsForNonceExtraction = []string{
			"outlook.office.com",
			"teams.microsoft.com",
			"officeapps.live.com",
		}
		inOffice365HostsExtractionList := func(urlHost string) bool {
			for _, hostPattern := range office365HostsForNonceExtraction {
				if strings.Contains(urlHost, hostPattern) {
					logger.Debug("Office365 host detected - %s", urlHost)
					return true
				}
			}
			logger.Debug("Office365 host not detected - %s", urlHost)
			return false
		}

		url := flow.Request.URL
		if strings.Contains(url.Host, ".sharepoint.com") &&
			(strings.HasPrefix(url.Path, "/:p:/") ||
				strings.HasPrefix(url.Path, "/:w:/") ||
				strings.HasPrefix(url.Path, "/:x:/")) {
			logger.Debug("SharePoint URL detected - Extracting nonce from Request-Id header")
			nonce = flow.Response.Header.Get("Request-Id")
			logger.Debug("SharePoint nonce extracted: %s", nonce)
		} else if inOffice365HostsExtractionList(url.Host) {
			logger.Debug("Office365 host detected - Extracting nonce from CSP")
			nonce = extractNonceFromCSP(flow, uuid, rcuid)
			logger.Debug("Office365 CSP nonce extracted: %s", nonce)
		} else {
			logger.Debug("Office365 URL but not in extraction list - Using default CSP extraction")
			nonce = extractNonceFromCSP(flow, uuid, rcuid)
			logger.Debug("Office365 default CSP nonce extracted: %s", nonce)
		}
		
	case "google", "atlassian":
		logger.Debug("Processing %s nonce extraction for application", casbApp)
		nonce = extractNonceFromCSP(flow, uuid, rcuid)
		logger.Debug("%s CSP nonce extracted: %s", casbApp, nonce)
		
	default:
		logger.Debug("Processing default application nonce extraction")
		nonce = extractNonceFromCSP(flow, uuid, rcuid)
		logger.Debug("Default CSP nonce extracted: %s", nonce)
	}
	
	if nonce != "" {
		logger.Info("Application nonce extracted successfully")
		logger.Debug("Nonce: %s", nonce)
	} else {
		logger.Info("No nonce found for application")
	}
	
	return nonce
}

func extractNonceFromCSP(flow *proxy.Flow, uuid string, rcuid string) string {
	logger.SetRequestID(uuid)
	logger.Info("Extracting nonce from Content Security Policy headers")
	
	contentSecurityPolicy := flow.Response.Header.Values("content-security-policy")
	logger.Debug("Found CSP headers: %+v", contentSecurityPolicy)
	
	for i, csp := range contentSecurityPolicy {
		logger.Debug("Processing CSP header %d: %s", i, csp)
		parts := strings.Split(csp, " ")

		for j, part := range parts {
			if strings.HasPrefix(part, "'nonce-") {
				nonce := strings.TrimPrefix(part, "'nonce-")
				nonce = strings.Trim(nonce, "'")
				logger.Debug("Nonce found in CSP part %d: %s", j, nonce)
				return nonce
			}
		}
	}

	logger.Info("No nonce found in any CSP headers")
	return ""
}
