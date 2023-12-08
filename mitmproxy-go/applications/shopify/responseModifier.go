package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	"strings"
)

func UpdateCookie(setCookieValue string) string {
	splitCookieValue := strings.Split(setCookieValue, ";")

	cookieValue := strings.Split(splitCookieValue[0], "=")

	cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1])
	fmt.Println("cookieValue[1] :", cookieValue[1])

	fmt.Println("cookieValue: ", cookieValue)
	splitCookieValue[0] = strings.Join(cookieValue, "=")
	fmt.Println("splitCookieValue[0]: ", splitCookieValue[0])
	fmt.Println("strings.Join(splitCookieValue, \"; \") : ", strings.Join(splitCookieValue, "; "))

	return strings.Join(splitCookieValue, "; ")
}

func UpdateCookieArr(setCookieArr []string) ([]string, bool) {
	for i := 0; i < len(setCookieArr); i++ {
		setCookieArr[i] = UpdateCookie(setCookieArr[i])
	}
	return setCookieArr, true
}

func ResponseModifier(flow *proxy.Flow) {
	fmt.Println("-----------------------(  Resp Start :    ", flow.Request.URL, "    )--------------------------------\n")

	if strings.Contains(flow.Request.URL.Host, ".shopify.com") {

		updatedCookie, updateCookieCheck := UpdateCookieArr(flow.Response.Header["Set-Cookie"])

		fmt.Println("@@@@@@@@@@@@@@@@@ CHECK --- ", updatedCookie)
		if updateCookieCheck {
			fmt.Println("---------------) Old Set-Cookie | ", flow.Response.Header["Set-Cookie"])
			flow.Response.Header.Del("Set-Cookie")

			for j := 0; j < len(updatedCookie); j++ {
				flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
			}

			fmt.Println("---------------) New Set-Cookie | ", strings.Join(updatedCookie, "; "))
		}
	}

	fmt.Println("-----------------------(  Resp End :    ", flow.Request.URL, "    )--------------------------------\n")

}
