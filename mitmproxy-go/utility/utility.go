package utility

import (
	"fmt"
	"log"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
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

func LogsOutput(request *http.Request, filepath string, funcName string, description string, parameters string, err any, uuid string, rcuid string) {
	log.Println("\n > Time Stamp : ", time.Now().String(), " | ", getUserEmail(request), " | Site URL : ", request.URL, " | File Path : ", filepath, " | Function Name : ", funcName, " | Description : ", description, " | Parameters Passed : ", parameters, " | Error Message : ", err, " | UUID :", uuid, " | RCUID : ", rcuid, "\n\n")
}

func GetClientIp(flow *proxy.Flow) string {
	if flow.Request.Header.Get("X-Forwarded-For") != "" {
		if strings.Contains(flow.Request.Header.Get("X-Forwarded-For"), ",") {
			return strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
		}
		return strings.Split(flow.Request.Header.Get("X-Forwarded-For"), ":")[0]
	} else {
		return strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
	}
}

func ParseCookieString(cookieString string) map[string]string {
	cookieMap := make(map[string]string)
	cookies := strings.Split(cookieString, "; ")

	if len(cookies) <= 1 {
		return nil
	}

	for _, cookiePair := range cookies {
		cookieParts := strings.SplitN(cookiePair, "=", 2)
		key := cookieParts[0]
		value, err := url.QueryUnescape(cookieParts[1])
		if err != nil {
			panic(err) // Handle errors appropriately
		}
		cookieMap[key] = value
	}

	return cookieMap
}

func BuildCookieString(cookieMap map[string]string) string {
	cookiePairs := make([]string, 0, len(cookieMap))
	for key, value := range cookieMap {
		encodedValue := url.QueryEscape(value)
		cookiePair := fmt.Sprintf("%s=%s", key, encodedValue)
		cookiePairs = append(cookiePairs, cookiePair)
	}
	return strings.Join(cookiePairs, "; ")
}

func ConvertStringToObjectId(objectId string) primitive.ObjectID {
	objectID, err := primitive.ObjectIDFromHex(objectId)
	if err != nil {
		return primitive.ObjectID{}
	}
	return objectID
}

func UpdateQueryParam(encodedStr, key, newValue string, uuid string, rcuid string) (string, bool) {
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

func GetQueryParam(encodedStr, key string, uuid string, rcuid string) (string, bool) {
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

func ReplaceErrorContextValuesInTemplate(templateString string, errContextMap map[string]string, uuid string, rcuid string) string {
	// Replacing substrings
	for key, value := range errContextMap {
		templateString = strings.ReplaceAll(templateString, key, value)
	}
	return templateString
}

func ExtractNonceFromCSP(csp string) (string, error) {
	// Split the CSP header into parts by spaces
	parts := strings.Split(csp, " ")

	// Loop through each part and find the one starting with 'nonce-'
	for _, part := range parts {
		if strings.HasPrefix(part, "'nonce-") {
			// Extract the value after 'nonce-' and trim the surrounding single quotes
			nonce := strings.TrimPrefix(part, "'nonce-")
			nonce = strings.Trim(nonce, "'")
			return nonce, nil
		}
	}

	// Return an error if no nonce is found
	return "", fmt.Errorf("nonce not found in CSP header")
}

func ReadFileAsString(filePath string) (string, error) {
	// Read the entire file content
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", err
	}

	// Convert the byte slice to a string and return
	return string(data), nil
}

func StringContainsInArr(arr []string, str string) bool {
	for _, v := range arr {
		if v == str {
			return true
		}
	}
	return false
}
