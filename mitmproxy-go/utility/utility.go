package utility

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"log"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func getUserEmail(request *http.Request) string {
	email, _ := request.Cookie("MOPROXY-USER-EMAIL")
	Email, _ := url.QueryUnescape(email.String())
	if Email != "" {
		Email = strings.Split(Email, "=")[1]
		return "User Email : " + Email
	} else {
		return "MOPROXY-USER-EMAIL - Cookie Value is not passed in this request!"
	}
}

func LogsOutput(request *http.Request, filepath string, funcName string, description string, parameters string, err any) {
	log.Println("\n > Time Stamp : ", time.Now().String(), " | ", getUserEmail(request), " | Site URL : ", request.URL, " | File Path : ", filepath, " | Function Name : ", funcName, " | Description : ", description, " | Parameters Passed : ", parameters, " | Error Message : ", err, "\n\n")
}

func GetClientIp(flow *proxy.Flow) string {
	if flow.Request.Header.Get("X-Forwarded-For") != "" {
		if strings.Contains(flow.Request.Header.Get("X-Forwarded-For"), ",") {
			return flow.ConnContext.ClientConn.Conn.LocalAddr().String()
		}
		return flow.Request.Header.Get("X-Forwarded-For")
	} else {
		return flow.ConnContext.ClientConn.Conn.LocalAddr().String()
	}
}

func GetCookieValue(request *http.Request, cookieName string) (string, error) {
	cookie, err := request.Cookie(cookieName)
	if err != nil {
		return "", err
	}
	return cookie.Value, nil
}

func ConvertStringToObjectId(objectId string) primitive.ObjectID {
	objectID, err := primitive.ObjectIDFromHex(objectId)
	if err != nil {
		return primitive.ObjectID{}
	}
	return objectID
}

func UpdateQueryParam(encodedStr, key, newValue string) (string, bool) {
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		return "", false
	}

	currentValue := values.Get(key)
	fmt.Printf("Current Value of '%s': %s\n", key, currentValue)
	if currentValue == "" {
		return "", false
	}

	// Update the value for the given key.
	values.Set(key, newValue)

	// Return the URL-encoded string.
	return values.Encode(), true
}

func GetQueryParam(encodedStr, key string) (string, bool) {
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		return "", false
	}

	currentValue := values.Get(key)
	fmt.Printf("Current Value of '%s': %s\n", key, currentValue)
	if currentValue == "" {
		return "", false
	}

	// Return the URL-encoded string.
	return currentValue, true
}

func ConvertToShopifyNonPlusProxiesStruct(data bson.M) *dbModels.ShopifyNonPlusProxy {
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct *dbModels.ShopifyNonPlusProxy
	err = bson.Unmarshal(bytes, &documentStruct)

	return documentStruct
}

func ConvertToCustomerStruct(data bson.M) dbModels.Customer {
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.Customer
	err = bson.Unmarshal(bytes, &documentStruct)

	return documentStruct
}

func ConvertToShopifyNonPlusGroupsStruct(data bson.M) dbModels.ShopifyNonPlusGroup {
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.ShopifyNonPlusGroup
	err = bson.Unmarshal(bytes, &documentStruct)

	return documentStruct
}

func ConvertRequestCookieStringToMapCASB(cookieString string) map[string]string {
	cookieMap := make(map[string]string)

	// Split the cookie string by "; " to get individual cookies
	cookiePairs := strings.Split(cookieString, "; ")
	for _, pair := range cookiePairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			cookieName := strings.TrimSpace(parts[0])
			cookieMap[cookieName] = parts[1]
		} else {
			fmt.Println("Invalid cookie format:", pair)
		}
	}

	return cookieMap
}

func JoinRequestCookiesStringCASB(cookieMap map[string]string) string {
	var kvPairs []string
	var err error

	// Iterate over the map and concatenate each key and value
	for key, value := range cookieMap {
		value, err = cipher_suite.DecryptXOR(value)
		if err != nil {
			fmt.Println("Cookie Decrypting Error: ", err)

		} else {
			kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", key, value))
		}
	}

	// Join all the key-value pairs using "; " as separator
	resultString := strings.Join(kvPairs, "; ")

	return resultString
}

func UpdateResponseCookieCASB(setCookieValue string) string {
	splitCookieValue := strings.Split(setCookieValue, ";")
	cookieValue := strings.Split(splitCookieValue[0], "=")
	cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1])
	splitCookieValue[0] = strings.Join(cookieValue, "=")

	return strings.Join(splitCookieValue, "; ")
}

func UpdateResponseCookieArrCASB(setCookieArr []string) ([]string, bool) {
	for i := 0; i < len(setCookieArr); i++ {
		setCookieArr[i] = UpdateResponseCookieCASB(setCookieArr[i])
	}
	return setCookieArr, true
}

func ReplaceErrorContextValuesInTemplate(templateString string, errContextMap map[string]string) string {
	// Replacing substrings
	for key, value := range errContextMap {
		fmt.Println(key, value)
		templateString = strings.ReplaceAll(templateString, key, value)
	}
	return templateString
}
