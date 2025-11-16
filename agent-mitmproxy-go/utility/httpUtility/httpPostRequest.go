package httpUtility

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
)

func PostRequest(url string, payload []byte, headers map[interface{}]interface{}) []byte {
	client := getDefaultClient()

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
	apiRespBody, err := io.ReadAll(apiResp.Body)
	if err != nil {
		fmt.Println("Error reading response apiRespBody | Error : ", http.StatusInternalServerError)
		return nil
	}

	return apiRespBody
}
