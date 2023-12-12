package deafult_application

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {

}

//func CustomResponse(flow *proxy.Flow) {
//	bodyContent := "Hello, this is a sample response."
//
//	// Create a new response
//	response := proxy.Response{
//		StatusCode: 200, // OK status
//		Header:     http.Header{},
//		Body:       []byte(bodyContent),
//		BodyReader: strings.NewReader(bodyContent),
//	}
//
//	// Set some sample headers
//	response.Header.Set("Content-Type", "text/html; charset=UTF-8")
//
//	flow.Response = &response
//}
