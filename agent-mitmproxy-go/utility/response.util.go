package utility

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/serviceModels"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
)

func DecodeResponseBody(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) ([]byte, error) {
	contentEncoding := headerInfo.ContentEncoding

	//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "DecodeResponseBody(response *http.Response, headerInfo *model.HeaderInfo) ([]byte, error)", "Decoding and Decompressing response body to body bytes.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), "No Error found!!!")

	switch contentEncoding {
	case "br":
		reader := brotli.NewReader(bytes.NewReader(flow.Response.Body))
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "DecodeResponseBody(response *http.Response, headerInfo *model.HeaderInfo) ([]byte, error)", "Error Occurred in brotli decompression.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), err)
			return nil, err
		}
		return responseBytes, nil
	case "gzip", "deflate":
		reader, err := gzip.NewReader(bytes.NewReader(flow.Response.Body))
		if err != nil {
			//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "DecodeResponseBody(response *http.Response, headerInfo *model.HeaderInfo) ([]byte, error)", "Error Occurred in gzip or deflate decompression.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), err)
			return nil, err
		}
		defer reader.Close()
		responseBytes, err := io.ReadAll(reader)
		if err != nil {
			//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "DecodeResponseBody(response *http.Response, headerInfo *model.HeaderInfo) ([]byte, error)", "Unknown decompression type discovered.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), err)
		}
		return responseBytes, nil
	default:
		return io.ReadAll(bytes.NewReader(flow.Response.Body))
	}
}

func ReEncodeResponseBody(flow *proxy.Flow, responseBytes []byte, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) {
	contentEncoding := headerInfo.ContentEncoding

	//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "ReEncodeResponseBody(response *http.Response, responseBytes []byte, headerInfo *model.HeaderInfo)", "Encoding response body.", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), "No Error found!!!")

	switch contentEncoding {
	case "br", "gzip", "deflate":
		var buf bytes.Buffer
		writer := brotli.NewWriter(&buf)
		_, err := writer.Write(responseBytes)
		if err != nil {
			//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "ReEncodeResponseBody(response *http.Response, responseBytes []byte, headerInfo *model.HeaderInfo)", "Error occurred while Encoding response body", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), err)
			return
		}
		err = writer.Close()
		if err != nil {
			//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "ReEncodeResponseBody(response *http.Response, responseBytes []byte, headerInfo *model.HeaderInfo)", "Error occurred while closing writer", fmt.Sprintf(" Encoding Type: "+StringConvertor(contentEncoding)), err)
			return
		}
		encodedBytes := buf.Bytes()
		flow.Response.Header.Set("Content-Encoding", "br")
		UpdateResponseBody(flow, encodedBytes, headerInfo.ContentLength, uuid, rcuid)
	default:
		UpdateResponseBody(flow, responseBytes, headerInfo.ContentLength, uuid, rcuid)
	}
}

func UpdateResponseBody(flow *proxy.Flow, encodedBytes []byte, contentLength *int64, uuid string, rcuid string) {
	//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "UpdateResponseBody(response *http.Response, encodedBytes []byte, contentLength *int64)", "Updated response body.", "No Parameters passed!!", "No Error found!!!")
	flow.Response.Body = encodedBytes
	*contentLength = int64(len(encodedBytes))
}

func UpdateContentLength(flow *proxy.Flow, contentLength *int64, uuid string, rcuid string) {
	if *contentLength > 0 {
		flow.Response.Header.Set("content-length", strconv.FormatInt(*contentLength, 10))
		//LogsOutput(flow.Response.Request, "util/flow.Response.util.go", "UpdateContentLength(response *http.Response, contentLength *int64)", "Updated Content Length.", fmt.Sprintf("ContentLength : "+StringConvertor(strconv.FormatInt(*contentLength, 10))), "No Error found!!!")
	}
}

func GetApplicationNonce(flow *proxy.Flow, casbApp string, uuid string, rcuid string) string {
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
	return nonce
}

func extractNonceFromCSP(flow *proxy.Flow, uuid string, rcuid string) string {
	contentSecurityPolicy := flow.Response.Header.Values("content-security-policy")
	for _, csp := range contentSecurityPolicy {
		parts := strings.Split(csp, " ")

		for _, part := range parts {
			if strings.HasPrefix(part, "'nonce-") {
				nonce := strings.TrimPrefix(part, "'nonce-")
				nonce = strings.Trim(nonce, "'")
				return nonce
			}
		}
	}
	return ""
}
