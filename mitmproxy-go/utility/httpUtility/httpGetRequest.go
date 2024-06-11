package httpUtility

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io/ioutil"
	"net/http"
)

func GetRequest(url string, query map[interface{}]interface{}, headers map[interface{}]interface{}) []byte {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: transport}

	queryString := "?"

	for key, value := range query {
		queryKey := fmt.Sprintf("%v", key)
		queryValue := fmt.Sprintf("%v", value)
		queryString += queryKey + "=" + queryValue + "&"
	}

	apiReq, err := http.NewRequest("GET", url+queryString, bytes.NewBuffer(nil))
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
