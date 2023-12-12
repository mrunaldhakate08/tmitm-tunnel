package utility

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"html/template"
	"log"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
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

func StringConvertor(value any) string {
	return fmt.Sprintf("%v", value)
}

func LogsOutput(request *http.Request, filepath string, funcName string, description string, parameters string, err any) {
	log.Println("\n > Time Stamp : ", time.Now().String(), " | ", getUserEmail(request), " | Site URL : ", request.URL, " | File Path : ", filepath, " | Function Name : ", funcName, " | Description : ", description, " | Parameters Passed : ", parameters, " | Error Message : ", err, "\n\n")
}

func GetClientIp(request *http.Request) string {
	if request.Header.Get("X-Forwarded-For") != "" {
		if strings.Contains(request.Header.Get("X-Forwarded-For"), ",") {
			LogsOutput(request, "util/utility.go", "func GetClientIp(request *http.Request) string ", "Returning Remote Address as multiple IPs are found in X-forwarded-for Header", "Returning IP: "+request.RemoteAddr, "No error Found")
			return request.RemoteAddr
		}
		LogsOutput(request, "util/utility.go", "func GetClientIp(request *http.Request) string ", "Returning X-forwarded-for IP", "Returning IP: "+request.Header.Get("X-Forwarded-For"), "No error Found")
		return request.Header.Get("X-Forwarded-For")
	} else {
		LogsOutput(request, "util/utility.go", "func GetClientIp(request *http.Request) string ", "Returning Remote Address IP", "Returning IP: "+request.RemoteAddr, "No error Found")
		return request.RemoteAddr
	}
}

func ExtractPathFromURL(path string, uuid string) string {
	firstSlashIndex := strings.Index(path, "/")                                            // Find the index of the first '/'
	secondSlashIndex := strings.Index(path[firstSlashIndex+1:], "/") + firstSlashIndex + 1 // Find the index of the second '/'
	result := path[:secondSlashIndex]                                                      // Extract the substring from the beginning to the second '/'

	if firstSlashIndex == 0 && secondSlashIndex == 0 {
		return path
	} else {
		return result
	}
}

func isPrivateIP(remoteAddr string) bool {
	reqIp := strings.Split(remoteAddr, ":")
	var ip net.IP

	if len(reqIp) <= 2 {
		ip = net.ParseIP(reqIp[0])
	} else {
		ip = net.ParseIP(remoteAddr)
	}

	return ip.IsPrivate()
}

func isLocalIP(request *http.Request) bool {
	var reqIP string

	if strings.Contains(request.RemoteAddr, "127.0.0.1") {
		reqIP = "127.0.0.1"
	} else {
		reqIP = request.RemoteAddr
	}

	if reqIP == "127.0.0.1" || reqIP == "::1" {
		return true
	}

	return false
}

func DecodeBase64Value(base64Key string) string {
	keyBytes, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return "nil"
	}

	return string(keyBytes)
}

func GetBaseDomain(urlString string) string {
	// Parse the URL
	parsedURL, err := url.Parse(urlString)
	if err != nil {
		return ""
	}

	// Split the host into its subdomains
	subdomains := strings.Split(parsedURL.Hostname(), ".")

	// Get the base domain
	baseDomain := ""
	if len(subdomains) >= 2 {
		baseDomain = "." + strings.Join(subdomains[len(subdomains)-2:], ".")
	}

	return baseDomain
}

func CalculateSHA512Hash(input string) (string, error) {
	hash := sha512.New()
	_, err := hash.Write([]byte(input))
	if err != nil {
		return "", err
	}
	hashValue := hash.Sum(nil)
	hashHex := hex.EncodeToString(hashValue)
	return hashHex, nil
}

// Implement renderTemplate function to render HTML templates
func RenderTemplate(w http.ResponseWriter, templateName string, context map[string]interface{}) {
	tmpl, err := template.ParseFiles(templateName)
	if err != nil {
		http.Error(w, "Error rendering template", http.StatusInternalServerError)
		return
	}

	err = tmpl.Execute(w, context)
	if err != nil {
		http.Error(w, "Error executing template", http.StatusInternalServerError)
		return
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

func ConvertToShopifyUsersStruct(data bson.M) *dbModels.ShopifyNonPlus {
	// Convert bson.M to bytes
	bytes, err := bson.Marshal(data)
	if err != nil {
		fmt.Println(err)
	}

	// Unmarshal bytes to struct
	var documentStruct *dbModels.ShopifyNonPlus
	err = bson.Unmarshal(bytes, &documentStruct)

	return documentStruct
}

func ValidateCookieHeader(headerValue string) bool {
	// Define a regex pattern that includes all standard symbols and alphanumeric characters.
	// Adjust the pattern to include any specific characters you want to allow.
	pattern := `^[a-zA-Z0-9 %$#!@^&*(){}+=_-]+$`

	// Compile the regex pattern
	regex, err := regexp.Compile(pattern)
	if err != nil {
		fmt.Println("Error compiling regex:", err)
		return false
	}

	// Check if the header value matches the pattern
	return regex.MatchString(headerValue)
}
