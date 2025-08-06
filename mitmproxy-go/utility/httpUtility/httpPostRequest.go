package httpUtility

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io/ioutil"
	"net/http"
)

func PostRequest(url string, payload []byte, headers map[interface{}]interface{}) []byte {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: transport}

	apiReq, err := http.NewRequest("POST", url, bytes.NewBuffer(payload))
	if err != nil {
		fmt.Println("Error creating request:", err)
		return nil
	}

	for header, value := range headers {
		headerName := fmt.Sprintf("%v", header)
		headerValue := fmt.Sprintf("%v", value)
		apiReq.Header.Set(headerName, headerValue)
	}

	apiResp, err := client.Do(apiReq)
	if err != nil {
		fmt.Println("Error reading response apiRespBody | Error :", http.StatusInternalServerError)
		fmt.Println(err)
		return nil
	}

	defer apiResp.Body.Close()

	// Read the response apiRespBody
	apiRespBody, err := ioutil.ReadAll(apiResp.Body)
	if err != nil {
		fmt.Println("Error reading response apiRespBody | Error : ", http.StatusInternalServerError)
		return nil
	}

	return apiRespBody
}
