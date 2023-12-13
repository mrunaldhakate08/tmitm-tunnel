package applicationCustomResponseHandler

import (
	"fmt"
	"io/ioutil"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
)

func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string) {
	filePath := utility.GetWorkingDirectory() + templatePath

	// Read the file into a byte slice
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		fmt.Println(err)
	}

	// Convert byte slice to string, if you need the HTML as a string
	bodyContent := string(data)

	//Replace the values in error template
	bodyContent = utility.ReplaceErrorContextValuesInTemplate(bodyContent, errcontextMap)

	fmt.Printf(bodyContent)
	// Create a new response
	response := proxy.Response{
		StatusCode: 200, // OK status
		Header:     http.Header{},
		Body:       []byte(bodyContent),
	}

	// Set some sample headers
	response.Header.Set("Content-Type", "text/html; charset=UTF-8")

	flow.Response = &response
}
