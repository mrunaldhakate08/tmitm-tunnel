package networkManager

import (
	"fmt"
	"net/http"
	"os"

	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"

	log "github.com/sirupsen/logrus"
)

// readHtmlData reads HTML content from a file path and returns it as a byte slice
// If the path is relative, it will be resolved relative to the working directory
func readHtmlData(filePath string) ([]byte, error) {
	// If path is empty, return error
	if filePath == "" {
		return nil, fmt.Errorf("file path is empty")
	}

	// If path doesn't start with / or ./, treat it as relative to working directory
	if len(filePath) > 0 && filePath[0] != '/' && !(len(filePath) > 1 && filePath[0] == '.' && filePath[1] == '/') {
		filePath = utility.GetWorkingDirectory() + "/" + filePath
	}

	// Read the HTML file
	htmlContent, err := os.ReadFile(filePath)
	if err != nil {
		log.Errorf("[readHtmlData] Failed to read HTML file from %s: %v", filePath, err)
		return nil, err
	}

	return htmlContent, nil
}

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	if flow.Request.URL.Host == "example.com" {
		htmlContent, _ := readHtmlData("serverComponents/resources/templates/blocked-screen.html")
		body := htmlContent
		flow.Response = &proxy.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
		}
		flow.Response.Header.Set("Content-Type", "text/html")
		flow.Response.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		return
	}
}
