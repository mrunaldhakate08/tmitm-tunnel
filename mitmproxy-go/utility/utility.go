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
<<<<<<< HEAD
	logger.Info("Extracting client IP address")

	if flow.Request.Header.Get("X-Forwarded-For") != "" {
		logger.Debug("X-Forwarded-For header found: %s", flow.Request.Header.Get("X-Forwarded-For"))

=======
	if flow.Request.Header.Get("X-Forwarded-For") != "" {
>>>>>>> upstream/Development
		if strings.Contains(flow.Request.Header.Get("X-Forwarded-For"), ",") {
			return strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
		}
		return strings.Split(flow.Request.Header.Get("X-Forwarded-For"), ":")[0]
	} else {
		return strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
	}
}

func ParseCookieString(cookieString string) map[string]string {
<<<<<<< HEAD
	logger.Info("Parsing cookie string")
	logger.Debug("Cookie string contains: %t", cookieString != "")

=======
>>>>>>> upstream/Development
	cookieMap := make(map[string]string)
	cookies := strings.Split(cookieString, "; ")

	if len(cookies) <= 1 {
		return nil
	}

	for _, cookiePair := range cookies {
		cookieParts := strings.SplitN(cookiePair, "=", 2)
<<<<<<< HEAD
		if len(cookieParts) != 2 {
			logger.Debug("Invalid cookie pair: %s", cookiePair != "")
			continue
		}

		key := cookieParts[0]
		value, err := url.QueryUnescape(cookieParts[1])
		if err != nil {
			logger.Error("Failed to unescape cookie value for key: %s - Error: %s", key, err)
			panic(err) // Handle errors appropriately
		}
		cookieMap[key] = value
		logger.Debug("Parsed cookie - Key: %s, Value Contains: %t", key, value != "")
	}

	logger.Debug("Cookie parsing completed - Total cookies: %+v", cookieMap != nil)
	logger.Info("Cookie parsing completed successfully")
=======
		key := cookieParts[0]
		value, err := url.QueryUnescape(cookieParts[1])
		if err != nil {
			panic(err) // Handle errors appropriately
		}
		cookieMap[key] = value
	}

>>>>>>> upstream/Development
	return cookieMap
}

func BuildCookieString(cookieMap map[string]string) string {
<<<<<<< HEAD
	logger.Info("Building cookie string from map")
	logger.Debug("Cookie map contains: %t", cookieMap != nil)

=======
>>>>>>> upstream/Development
	cookiePairs := make([]string, 0, len(cookieMap))
	for key, value := range cookieMap {
		encodedValue := url.QueryEscape(value)
		cookiePair := fmt.Sprintf("%s=%s", key, encodedValue)
		cookiePairs = append(cookiePairs, cookiePair)
<<<<<<< HEAD
		logger.Debug("Built cookie pair - Key: %s, Encoded Value Contains: %t", key, encodedValue != "")
	}

	result := strings.Join(cookiePairs, "; ")
	logger.Info("Cookie string built successfully")
	logger.Debug("Cookie string contains: %t", result != "")
	return result
}

func ConvertStringToObjectId(objectId string) primitive.ObjectID {
	logger.Info("Converting string to ObjectID")
	logger.Debug("ObjectID string: %s", objectId)

	objectID, err := primitive.ObjectIDFromHex(objectId)
	if err != nil {
		logger.Error("Failed to convert string to ObjectID: %s - Error: %s", objectId, err)
		return primitive.ObjectID{}
	}

	logger.Info("ObjectID conversion successful")
	logger.Debug("ObjectID: %s", objectID.Hex())
=======
	}
	return strings.Join(cookiePairs, "; ")
}

func ConvertStringToObjectId(objectId string) primitive.ObjectID {
	objectID, err := primitive.ObjectIDFromHex(objectId)
	if err != nil {
		return primitive.ObjectID{}
	}
>>>>>>> upstream/Development
	return objectID
}

func UpdateQueryParam(encodedStr, key, newValue string, uuid string, rcuid string) (string, bool) {
<<<<<<< HEAD
	logger.Info("Updating query parameter")
	logger.Debug("Query parameter update details - Key: %s, New Value: %s", key, newValue)

	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		logger.Error("Failed to parse query string: %s - Error: %s", encodedStr, err)
=======
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
>>>>>>> upstream/Development
		return "", false
	}

	currentValue := values.Get(key)
<<<<<<< HEAD
	logger.Debug("Current value of '%s': %s", key, currentValue)

=======
	fmt.Printf("Current Value of '%s': %s\n", key, currentValue)
>>>>>>> upstream/Development
	if currentValue == "" {
		return "", false
	}

	// Update the value for the given key.
	values.Set(key, newValue)

	// Return the URL-encoded string.
	return values.Encode(), true
}

func GetQueryParam(encodedStr, key string, uuid string, rcuid string) (string, bool) {
<<<<<<< HEAD
	logger.Info("Getting query parameter")
	logger.Debug("Query parameter: %s", key)

	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		logger.Error("Failed to parse query string: %s - Error: %s", encodedStr, err)
=======
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
>>>>>>> upstream/Development
		return "", false
	}

	currentValue := values.Get(key)
<<<<<<< HEAD
	logger.Debug("Current value of '%s': %s", key, currentValue)

=======
	fmt.Printf("Current Value of '%s': %s\n", key, currentValue)
>>>>>>> upstream/Development
	if currentValue == "" {
		return "", false
	}

	// Return the URL-encoded string.
	return currentValue, true
}

func ConvertToShopifyNonPlusProxiesStruct(data bson.M) *dbModels.ShopifyNonPlusProxy {
<<<<<<< HEAD
	logger.Info("Converting BSON data to ShopifyNonPlusProxy struct")
	logger.Debug("BSON data: %+v", data)

	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Error("Failed to marshal BSON data to bytes: %+v - Error: %s", data, err)
=======
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		fmt.Println(err)
>>>>>>> upstream/Development
	}

	// Unmarshal bytes to struct
	var documentStruct *dbModels.ShopifyNonPlusProxy
	err = bson.Unmarshal(bytes, &documentStruct)
<<<<<<< HEAD
	if err != nil {
		logger.Error("Failed to unmarshal bytes to ShopifyNonPlusProxy struct: %+v - Error: %s", data, err)
	}

	logger.Info("ShopifyNonPlusProxy struct conversion completed successfully")
	logger.Debug("ShopifyNonPlusProxy struct: %+v", documentStruct)
=======

>>>>>>> upstream/Development
	return documentStruct
}

func ConvertToCustomerStruct(data bson.M) dbModels.Customer {
<<<<<<< HEAD
	logger.Info("Converting BSON data to Customer struct")
	logger.Debug("BSON data: %+v", data)

	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Error("Failed to marshal BSON data to bytes: %+v - Error: %s", data, err)
=======
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
>>>>>>> upstream/Development
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.Customer
	err = bson.Unmarshal(bytes, &documentStruct)
<<<<<<< HEAD
	if err != nil {
		logger.Error("Failed to unmarshal bytes to Customer struct: %+v - Error: %s", data, err)
	}
=======
>>>>>>> upstream/Development

	return documentStruct
}

func ConvertToShopifyNonPlusGroupsStruct(data bson.M) dbModels.ShopifyNonPlusGroup {
<<<<<<< HEAD
	logger.Debug("Converting BSON data to ShopifyNonPlusGroup struct")

	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Error("Failed to marshal BSON data to bytes: %+v - Error: %s", data, err)
=======
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
>>>>>>> upstream/Development
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.ShopifyNonPlusGroup
	err = bson.Unmarshal(bytes, &documentStruct)
<<<<<<< HEAD
	if err != nil {
		logger.Error("Failed to unmarshal bytes to ShopifyNonPlusGroup struct: %+v - Error: %s", bytes, err)
	}
=======
>>>>>>> upstream/Development

	return documentStruct
}

func ReplaceErrorContextValuesInTemplate(templateString string, errContextMap map[string]string, uuid string, rcuid string) string {
<<<<<<< HEAD
	logger.Info("Starting template context value replacement")
	logger.Debug("Template replacement details - Template String: %s, Context entries: %+v",
		templateString, errContextMap)

=======
>>>>>>> upstream/Development
	// Replacing substrings
	for key, value := range errContextMap {
		templateString = strings.ReplaceAll(templateString, key, value)
	}
<<<<<<< HEAD

	logger.Debug("Template context replacement completed - Final Template String: %s", templateString)
	logger.Info("Template context replacement completed successfully")
=======
>>>>>>> upstream/Development
	return templateString
}

func ExtractNonceFromCSP(csp string) (string, error) {
<<<<<<< HEAD
	logger.Info("Extracting nonce from CSP string")
	logger.Debug("CSP string: %s", csp)

=======
>>>>>>> upstream/Development
	// Split the CSP header into parts by spaces
	parts := strings.Split(csp, " ")

	// Loop through each part and find the one starting with 'nonce-'
	for _, part := range parts {
		if strings.HasPrefix(part, "'nonce-") {
			// Extract the value after 'nonce-' and trim the surrounding single quotes
			nonce := strings.TrimPrefix(part, "'nonce-")
			nonce = strings.Trim(nonce, "'")
<<<<<<< HEAD
			logger.Debug("Nonce found in CSP part: %s", nonce)
=======
>>>>>>> upstream/Development
			return nonce, nil
		}
	}

	// Return an error if no nonce is found
	return "", fmt.Errorf("nonce not found in CSP header")
}

func ReadFileAsString(filePath string) (string, error) {
<<<<<<< HEAD
	logger.Info("Reading file as string")
	logger.Debug("File path: %s", filePath)

	// Read the entire file content
	data, err := os.ReadFile(filePath)
	if err != nil {
		logger.Error("Failed to read file: %s - Error: %s", filePath, err)
=======
	// Read the entire file content
	data, err := os.ReadFile(filePath)
	if err != nil {
>>>>>>> upstream/Development
		return "", err
	}

	// Convert the byte slice to a string and return
<<<<<<< HEAD
	result := string(data)
	logger.Info("File read successfully")
	return result, nil
}

func StringContainsInArr(arr []string, str string) bool {
	logger.Info("Checking if string exists in array")
	logger.Debug("String: %s, Array: %+v", str, arr)

	for _, v := range arr {
		if v == str {
			logger.Debug("String found: %s", v)
			return true
		}
	}

	logger.Info("String not found in array")
=======
	return string(data), nil
}

func StringContainsInArr(arr []string, str string) bool {
	for _, v := range arr {
		if v == str {
			return true
		}
	}
>>>>>>> upstream/Development
	return false
}
