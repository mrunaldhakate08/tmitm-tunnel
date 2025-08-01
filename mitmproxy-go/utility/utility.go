package utility

import (
	"fmt"
	"log"
	"mitmproxy-go/loggerComponents/logger"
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
	logger.Info("Getting working directory")
	cwd, err := os.Getwd()
	if err != nil {
		logger.ErrorWithErr(err, "Failed to get working directory")
		panic(err)
	}

	logger.Debug("Working directory retrieved: %s", cwd)
	logger.Info("Working directory retrieved successfully")
	return fmt.Sprintf(cwd)
}

func getUserEmail(request *http.Request) string {
	logger.Info("Getting user email from cookie")
	email, _ := request.Cookie("MOPROXY-USER-EMAIL")
	Email, _ := url.QueryUnescape(email.String())
	if Email != "" {
		Email = strings.Split(Email, "=")[1]
		logger.Debug("User email extracted from cookie: %s", Email)
		return "User Email : " + Email
	} else {
		logger.Debug("MOPROXY-USER-EMAIL cookie not found in request")
		return "MOPROXY-USER-EMAIL - Cookie Value is not passed in this request!"
	}
}

func LogsOutput(request *http.Request, filepath string, funcName string, description string, parameters string, err any, uuid string, rcuid string) {
	log.Println("\n > Time Stamp : ", time.Now().String(), " | ", getUserEmail(request), " | Site URL : ", request.URL, " | File Path : ", filepath, " | Function Name : ", funcName, " | Description : ", description, " | Parameters Passed : ", parameters, " | Error Message : ", err, " | UUID :", uuid, " | RCUID : ", rcuid, "\n\n")
}

func GetClientIp(flow *proxy.Flow) string {
	logger.Info("Extracting client IP address")
	
	if flow.Request.Header.Get("X-Forwarded-For") != "" {
		logger.Debug("X-Forwarded-For header found: %s", flow.Request.Header.Get("X-Forwarded-For"))
		
		if strings.Contains(flow.Request.Header.Get("X-Forwarded-For"), ",") {
			clientIP := strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
			logger.Debug("Multiple IPs in X-Forwarded-For - Using remote address: %s", clientIP)
			return clientIP
		}
		clientIP := strings.Split(flow.Request.Header.Get("X-Forwarded-For"), ":")[0]
		logger.Debug("Single IP in X-Forwarded-For - Using: %s", clientIP)
		return clientIP
	} else {
		clientIP := strings.Split(flow.ConnContext.ClientConn.Conn.RemoteAddr().String(), ":")[0]
		logger.Debug("No X-Forwarded-For header - Using remote address: %s", clientIP)
		return clientIP
	}
}

func ParseCookieString(cookieString string) map[string]string {
	logger.Info("Parsing cookie string")
	logger.Debug("Cookie string: %s", cookieString)

	cookieMap := make(map[string]string)
	cookies := strings.Split(cookieString, "; ")

	if len(cookies) <= 1 {
		logger.Debug("No valid cookies found in string")
		return nil
	}

	logger.Debug("Found cookie pairs: %+v", cookies)
	
	for i, cookiePair := range cookies {
		cookieParts := strings.SplitN(cookiePair, "=", 2)
		if len(cookieParts) != 2 {
			logger.Debug("Invalid cookie pair %d: %s", i+1, cookiePair)
			continue
		}
		
		key := cookieParts[0]
		value, err := url.QueryUnescape(cookieParts[1])
		if err != nil {
			logger.Debug("Failed to unescape cookie value for key: %s", key)
			logger.ErrorWithErr(err, "Failed to unescape cookie value for key: %s", key)
			panic(err) // Handle errors appropriately
		}
		cookieMap[key] = value
		logger.Debug("Parsed cookie - Key: %s, Value: %s", key, value)
	}

	logger.Debug("Cookie parsing completed - Total cookies: %d", len(cookieMap))
	logger.Info("Cookie parsing completed successfully")
	return cookieMap
}

func BuildCookieString(cookieMap map[string]string) string {
	logger.Info("Building cookie string from map")
	logger.Debug("Cookie map: %+v", cookieMap)
	
	cookiePairs := make([]string, 0, len(cookieMap))
	for key, value := range cookieMap {
		encodedValue := url.QueryEscape(value)
		cookiePair := fmt.Sprintf("%s=%s", key, encodedValue)
		cookiePairs = append(cookiePairs, cookiePair)
		logger.Debug("Built cookie pair - Key: %s, Encoded Value: %s", key, encodedValue)
	}
	
	result := strings.Join(cookiePairs, "; ")
	logger.Info("Cookie string built successfully")
	logger.Debug("Cookie string: %s", result)
	return result
}

func ConvertStringToObjectId(objectId string) primitive.ObjectID {
	logger.Info("Converting string to ObjectID")
	logger.Debug("ObjectID string: %s", objectId)
	
	objectID, err := primitive.ObjectIDFromHex(objectId)
	if err != nil {
		logger.Debug("Failed to convert string to ObjectID: %s", objectId)
		logger.ErrorWithErr(err, "Failed to convert string to ObjectID: %s", objectId)
		return primitive.ObjectID{}
	}
	
	logger.Info("ObjectID conversion successful")
	logger.Debug("ObjectID: %s", objectID.Hex())
	return objectID
}

func UpdateQueryParam(encodedStr, key, newValue string, uuid string, rcuid string) (string, bool) {
	logger.SetRequestID(uuid)
	
	logger.Info("Updating query parameter")
	logger.Debug("Query parameter update details - Key: %s, New Value: %s", key, newValue)
	
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		logger.Debug("Failed to parse query string: %s", encodedStr)
		logger.ErrorWithErr(err, "Failed to parse query string: %s", encodedStr)
		return "", false
	}

	currentValue := values.Get(key)
	logger.Debug("Current value of '%s': %s", key, currentValue)
	
	if currentValue == "" {
		logger.Debug("Key '%s' not found in query string", key)
		return "", false
	}

	// Update the value for the given key.
	values.Set(key, newValue)
	logger.Debug("Query parameter updated - Key: %s, Old Value: %s, New Value: %s", key, currentValue, newValue)

	// Return the URL-encoded string.
	result := values.Encode()
	logger.Debug("Updated query string: %s", result)
	logger.Info("Query parameter updated successfully")
	return result, true
}

func GetQueryParam(encodedStr, key string, uuid string, rcuid string) (string, bool) {
	logger.SetRequestID(uuid)
	logger.Info("Getting query parameter")
	logger.Debug("Query parameter: %s", key)
	
	// Parse the URL-encoded string.
	values, err := url.ParseQuery(encodedStr)
	if err != nil {
		logger.Debug("Failed to parse query string: %s", encodedStr)
		logger.ErrorWithErr(err, "Failed to parse query string: %s", encodedStr)
		return "", false
	}

	currentValue := values.Get(key)
	logger.Debug("Current value of '%s': %s", key, currentValue)
	
	if currentValue == "" {
		logger.Debug("Key '%s' not found in query string", key)
		return "", false
	}

	logger.Debug("Query parameter retrieved successfully - Key: %s, Value: %s", key, currentValue)
	logger.Info("Query parameter retrieved successfully")
	return currentValue, true
}

func ConvertToShopifyNonPlusProxiesStruct(data bson.M) *dbModels.ShopifyNonPlusProxy {
	logger.Info("Converting BSON data to ShopifyNonPlusProxy struct")
	logger.Debug("BSON data: %+v", data)
	
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Debug("Failed to marshal BSON data to bytes: %+v", data)
		logger.ErrorWithErr(err, "Failed to marshal BSON data to bytes")
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct *dbModels.ShopifyNonPlusProxy
	err = bson.Unmarshal(bytes, &documentStruct)
	if err != nil {
		logger.Debug("Failed to unmarshal bytes to ShopifyNonPlusProxy struct: %+v", data)
		logger.ErrorWithErr(err, "Failed to unmarshal bytes to ShopifyNonPlusProxy struct")
	}

	logger.Info("ShopifyNonPlusProxy struct conversion completed successfully")
	return documentStruct
}

func ConvertToCustomerStruct(data bson.M) dbModels.Customer {
	logger.Info("Converting BSON data to Customer struct")
	logger.Debug("BSON data: %+v", data)
	
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Debug("Failed to marshal BSON data to bytes: %+v", data)
		logger.ErrorWithErr(err, "Failed to marshal BSON data to bytes")
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.Customer
	err = bson.Unmarshal(bytes, &documentStruct)
	if err != nil {
		logger.Debug("Failed to unmarshal bytes to Customer struct: %+v", data)
		logger.ErrorWithErr(err, "Failed to unmarshal bytes to Customer struct")
	}

	logger.Debug("Customer struct: %+v", documentStruct)
	logger.Info("Customer struct conversion completed successfully")
	return documentStruct
}

func ConvertToShopifyNonPlusGroupsStruct(data bson.M) dbModels.ShopifyNonPlusGroup {
	logger.Debug("Converting BSON data to ShopifyNonPlusGroup struct")
	
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		logger.Debug("Failed to marshal BSON data to bytes: %+v", data)
		logger.ErrorWithErr(err, "Failed to marshal BSON data to bytes")
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct dbModels.ShopifyNonPlusGroup
	err = bson.Unmarshal(bytes, &documentStruct)
	if err != nil {
		logger.Debug("Failed to unmarshal bytes to ShopifyNonPlusGroup struct: %+v", bytes)
		logger.ErrorWithErr(err, "Failed to unmarshal bytes to ShopifyNonPlusGroup struct")
	}

	logger.Debug("ShopifyNonPlusGroup struct: %+v", documentStruct)
	logger.Info("ShopifyNonPlusGroup struct conversion completed successfully")
	return documentStruct
}

func ReplaceErrorContextValuesInTemplate(templateString string, errContextMap map[string]string, uuid string, rcuid string) string {
	logger.SetRequestID(uuid)
	
	logger.Info("Starting template context value replacement")
	logger.Debug("Template replacement details - Template length: %d, Context entries: %d", 
		len(templateString), len(errContextMap))
	
	// Replacing substrings
	for key, value := range errContextMap {
		logger.Debug("Replacing template placeholder - Key: %s, Value: %s", key, value)
		templateString = strings.ReplaceAll(templateString, key, value)
	}
	
	logger.Debug("Template context replacement completed - Final length: %d", len(templateString))
	logger.Info("Template context replacement completed successfully")
	return templateString
}

func ExtractNonceFromCSP(csp string) (string, error) {
	logger.Info("Extracting nonce from CSP string")
	logger.Debug("CSP string: %s", csp)
	
	// Split the CSP header into parts by spaces
	parts := strings.Split(csp, " ")
	logger.Debug("CSP split into %+v parts", parts)

	// Loop through each part and find the one starting with 'nonce-'
	for i, part := range parts {
		if strings.HasPrefix(part, "'nonce-") {
			// Extract the value after 'nonce-' and trim the surrounding single quotes
			nonce := strings.TrimPrefix(part, "'nonce-")
			nonce = strings.Trim(nonce, "'")
			logger.Debug("Nonce found in CSP part %d: %s", i+1, nonce)
			return nonce, nil
		}
	}

	// Return an error if no nonce is found
	logger.Info("No nonce found in CSP string")
	return "", fmt.Errorf("nonce not found in CSP header")
}

func ReadFileAsString(filePath string) (string, error) {
	logger.Info("Reading file as string")
	logger.Debug("File path: %s", filePath)
	
	// Read the entire file content
	data, err := os.ReadFile(filePath)
	if err != nil {
		logger.Debug("Failed to read file: %s", filePath)
		logger.ErrorWithErr(err, "Failed to read file: %s", filePath)
		return "", err
	}

	// Convert the byte slice to a string and return
	result := string(data)
	logger.Info("File read successfully")
	logger.Debug("File size: %d bytes", len(result))
	return result, nil
}

func StringContainsInArr(arr []string, str string) bool {
	logger.Info("Checking if string exists in array")
	logger.Debug("String: %s, Array: %+v", str, arr)
	
	for i, v := range arr {
		if v == str {
			logger.Debug("String found at index %d", i)
			return true
		}
	}
	
	logger.Info("String not found in array")
	return false
}
