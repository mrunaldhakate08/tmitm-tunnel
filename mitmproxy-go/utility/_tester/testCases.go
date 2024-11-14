package _tester

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	uuid "github.com/satori/go.uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

var getUserEmailTestCases = []testCasesStructure{
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user@example.com"}}},
		testExpectedOutput: "User Email : user@example.com",
		description:        "Should return the email extracted from the cookie",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL="}}},
		testExpectedOutput: "User Email : ",
		description:        "Should handle empty email cookie value gracefully",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {}}},
		testExpectedOutput: "MOPROXY-USER-EMAIL - Cookie Value is not passed in this request!",
		description:        "Should handle missing cookie gracefully",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user%40example.com"}}},
		testExpectedOutput: "User Email : user@example.com",
		description:        "Should correctly decode and return the email from a URL-encoded cookie",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user%2Eexample%40email%2Ecom"}}}, // 'user.example@email.com' URL encoded
		testExpectedOutput: "User Email : user.example@email.com",
		description:        "Should handle special characters in the email correctly",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user@.com"}}},
		testExpectedOutput: "User Email : user@.com", // Will return the malformed email as the function doesn't validate the email
		description:        "Should return malformed email without validation",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=@example.com"}}},
		testExpectedOutput: "User Email : @example.com",
		description:        "Should return the domain-only value from the cookie",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user%20name@example.com"}}}, // 'user name@example.com' with space in the name
		testExpectedOutput: "User Email : user name@example.com",
		description:        "Should handle spaces in the email correctly when URL encoded",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user%zzexample.com"}}},
		testExpectedOutput: "MOPROXY-USER-EMAIL - Cookie Value is not passed in this request!",
		description:        "Should handle errors in URL decoding gracefully",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user1@example.com; MOPROXY-USER-EMAIL=user2@example.com"}}},
		testExpectedOutput: "User Email : user1@example.com", // It should return the first cookie value
		description:        "Should handle multiple cookies with the same key and return the first one",
	},
}

// Test cases for GetClientIp function
var getClientIpTestCases = []testCasesStructure{
	{
		input: &proxy.Flow{
			Request: &proxy.Request{ // Directly initialize the proxy.Request struct
				Header: map[string][]string{"X-Forwarded-For": {"192.168.0.1"}},
			},
		},
		testExpectedOutput: "192.168.0.1",
		description:        "Should return the X-Forwarded-For IP address",
	},
	{
		input: &proxy.Flow{
			Request: &proxy.Request{
				Header: map[string][]string{},
			},
		},
		testExpectedOutput: "192.168.0.2", // Replace with actual client IP logic for local connection
		description:        "Should return the local client IP when X-Forwarded-For is not available",
	},
}

// Test cases for ParseCookieString function
var parseCookieStringTestCases = []testCasesStructure{
	{
		input:              "name=John; role=admin",
		testExpectedOutput: map[string]string{"name": "John", "role": "admin"},
		description:        "Should parse multiple key-value pairs correctly",
	},
	{
		input:              "empty=",
		testExpectedOutput: nil, // Expecting nil due to empty value without key
		description:        "Should handle empty value correctly",
	},
	{
		input:              "",
		testExpectedOutput: nil, // Expecting nil as no cookies are present
		description:        "Should handle empty cookie string correctly",
	},
	{
		input:              "name=John%20Doe; lang=en%20US",
		testExpectedOutput: map[string]string{"name": "John Doe", "lang": "en US"},
		description:        "Should handle URL-encoded cookie values correctly",
	},
	{
		input:              "=emptyValue",
		testExpectedOutput: nil, // Expecting nil due to missing key
		description:        "Should handle empty key correctly",
	},
	{
		input:              "name=John@Doe; role=admin#1",
		testExpectedOutput: map[string]string{"name": "John@Doe", "role": "admin#1"},
		description:        "Should handle cookies with special characters correctly",
	},
	{
		input:              "name=John=Doe; role=admin",
		testExpectedOutput: map[string]string{"name": "John=Doe", "role": "admin"},
		description:        "Should handle cookies with multiple equal signs in value correctly",
	},
	{
		input:              "path=%2Fhome%2Fuser%2F; user=admin",
		testExpectedOutput: map[string]string{"path": "/home/user/", "user": "admin"},
		description:        "Should decode special characters in cookie values correctly",
	},
}

// Test cases for BuildCookieString function
var buildCookieStringTestCases = []testCasesStructure{
	{
		input:              map[string]string{"name": "John", "role": "admin"},
		testExpectedOutput: "name=John; role=admin",
		description:        "Should build a valid cookie string from a map",
	},
	{
		input:              map[string]string{"username": "John@Doe", "password": "p@ssw0rd"},
		testExpectedOutput: "username=John%40Doe; password=p%40ssw0rd", // Special characters should be URL encoded
		description:        "Should correctly URL encode special characters in cookie values",
	},
	{
		input:              map[string]string{"username": "Alice", "emptyValue": ""},
		testExpectedOutput: "username=Alice; emptyValue=",
		description:        "Should handle empty string values correctly",
	},
	{
		input:              map[string]string{"sessionId": "abc123"},
		testExpectedOutput: "sessionId=abc123",
		description:        "Should handle a single key-value pair correctly",
	},
	{
		input:              map[string]string{"searchQuery": "hello world"},
		testExpectedOutput: "searchQuery=hello+world", // `+` is correct for space encoding
		description:        "Should correctly URL encode spaces in the cookie value",
	},
	{
		input:              map[string]string{"key1": "value&1", "key2": "value#2"},
		testExpectedOutput: "key1=value%261; key2=value%232", // Special characters should be URL encoded
		description:        "Should handle special characters like '&' and '#' in the cookie values",
	},
	{
		input:              map[string]string{"": "emptyKey", "validKey": "value"},
		testExpectedOutput: "=emptyKey; validKey=value",
		description:        "Should handle empty keys in the map",
	},
	{
		input:              map[string]string{},
		testExpectedOutput: "",
		description:        "Should return an empty string when no cookies are provided",
	},
	{
		input:              map[string]string{"encodedKey": "value%20with%20spaces", "anotherKey": "value%3Dencoded"},
		testExpectedOutput: "encodedKey=value%2520with%2520spaces; anotherKey=value%253Dencoded",
		description:        "Should URL encode already URL-encoded values",
	},
}

// Test cases for ConvertStringToObjectId function
var convertStringToObjectIdTestCases = []testCasesStructure{
	{
		input:              "605c72ef1532073d9c9f8f7f",                                                                                  // Example valid ObjectID
		testExpectedOutput: func() primitive.ObjectID { obj, _ := primitive.ObjectIDFromHex("605c72ef1532073d9c9f8f7f"); return obj }(), // Handle both ObjectID and error
		description:        "Should convert valid string to ObjectID",
	},
	{
		input:              "invalid-object-id",  // Invalid ObjectID format
		testExpectedOutput: primitive.ObjectID{}, // Return empty ObjectID on error
		description:        "Should return empty ObjectID for invalid string",
	},
	{
		input:              "1234567890abcdef12345678",                                                                                  // Another valid ObjectID
		testExpectedOutput: func() primitive.ObjectID { obj, _ := primitive.ObjectIDFromHex("1234567890abcdef12345678"); return obj }(), // Handle both ObjectID and error
		description:        "Should convert another valid string to ObjectID",
	},
	{
		input:              "",                   // Empty string
		testExpectedOutput: primitive.ObjectID{}, // Return empty ObjectID for empty string
		description:        "Should return empty ObjectID for empty string",
	},
	{
		input:              "605c72ef1532073d9c9f8f7g", // Invalid ObjectID with a non-hex character ('g')
		testExpectedOutput: primitive.ObjectID{},       // Return empty ObjectID for invalid character in string
		description:        "Should return empty ObjectID for string with non-hex character",
	},
	{
		input:              "000000000000000000000000",                                                                                  // Valid ObjectID with all zeros
		testExpectedOutput: func() primitive.ObjectID { obj, _ := primitive.ObjectIDFromHex("000000000000000000000000"); return obj }(), // Handle both ObjectID and error
		description:        "Should convert string with all zeros to ObjectID",
	},
	{
		input: "abc123def4567890abc123def", // Random valid ObjectID
		testExpectedOutput: func() primitive.ObjectID {
			obj, _ := primitive.ObjectIDFromHex("abc123def4567890abc123def")
			return obj
		}(), // Handle both ObjectID and error
		description: "Should convert another valid random string to ObjectID",
	},
	{
		input:              "605c72ef1532073d9c9f8f", // Valid 24-character string (missing 1 character)
		testExpectedOutput: primitive.ObjectID{},     // Should return empty ObjectID for incomplete ObjectID string
		description:        "Should return empty ObjectID for string with incomplete ObjectID",
	},
	{
		input:              "12345",              // Too short to be a valid ObjectID
		testExpectedOutput: primitive.ObjectID{}, // Should return empty ObjectID for too short string
		description:        "Should return empty ObjectID for string that is too short",
	},
}

// Test cases for UpdateQueryParam function
var updateQueryParamTestCases = []struct {
	inputEncodedStr    string
	key                string
	newValue           string
	uuid               string
	rcuid              string
	testExpectedOutput string
	testExpectedStatus bool
	description        string
}{
	{
		inputEncodedStr:    "name=John&age=25",
		key:                "name",
		newValue:           "Alice",
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "name=Alice&age=25",
		testExpectedStatus: true,
		description:        "Should update an existing query parameter",
	},
	{
		inputEncodedStr:    "user=Bob&role=admin",
		key:                "role",
		newValue:           "user",
		uuid:               "789",
		rcuid:              "101",
		testExpectedOutput: "user=Bob&role=user",
		testExpectedStatus: true,
		description:        "Should update an existing query parameter with new value",
	},
	{
		inputEncodedStr:    "search=hello&query=world",
		key:                "query",
		newValue:           "universe",
		uuid:               "102",
		rcuid:              "103",
		testExpectedOutput: "search=hello&query=universe",
		testExpectedStatus: true,
		description:        "Should update the query parameter value when present",
	},
	{
		inputEncodedStr:    "search=hello&query=world",
		key:                "nonexistent",
		newValue:           "value",
		uuid:               "104",
		rcuid:              "105",
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return an empty result when the key is not found",
	},
	{
		inputEncodedStr:    "search=hello&query=world",
		key:                "query",
		newValue:           "",
		uuid:               "106",
		rcuid:              "107",
		testExpectedOutput: "search=hello&query=",
		testExpectedStatus: true,
		description:        "Should handle updating with an empty value",
	},
	{
		inputEncodedStr:    "user=John&role=admin&uuid=abc123",
		key:                "uuid",
		newValue:           "def456",
		uuid:               "108",
		rcuid:              "109",
		testExpectedOutput: "user=John&role=admin&uuid=def456",
		testExpectedStatus: true,
		description:        "Should handle UUID as a query parameter correctly",
	},
	{
		inputEncodedStr:    "",
		key:                "key1",
		newValue:           "value1",
		uuid:               "110",
		rcuid:              "111",
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return empty for empty query string",
	},
	{
		inputEncodedStr:    "key1=value1",
		key:                "key1",
		newValue:           "value2",
		uuid:               "112",
		rcuid:              "113",
		testExpectedOutput: "key1=value2",
		testExpectedStatus: true,
		description:        "Should update a single key-value pair in query string",
	},
}

// Test cases for GetQueryParam function
var getQueryParamTestCases = []struct {
	inputEncodedStr    string
	key                string
	uuid               string
	rcuid              string
	testExpectedOutput string
	testExpectedStatus bool
	description        string
}{
	{
		inputEncodedStr:    "name=John&age=25",
		key:                "name",
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "John",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'name'",
	},
	{
		inputEncodedStr:    "user=Bob&role=admin",
		key:                "role",
		uuid:               "789",
		rcuid:              "101",
		testExpectedOutput: "admin",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'role'",
	},
	{
		inputEncodedStr:    "search=hello&query=world",
		key:                "query",
		uuid:               "102",
		rcuid:              "103",
		testExpectedOutput: "world",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'query'",
	},
	{
		inputEncodedStr:    "search=hello&query=world",
		key:                "nonexistent",
		uuid:               "104",
		rcuid:              "105",
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return empty result for nonexistent parameter",
	},
	{
		inputEncodedStr:    "user=John&role=admin&uuid=abc123",
		key:                "uuid",
		uuid:               "108",
		rcuid:              "109",
		testExpectedOutput: "abc123",
		testExpectedStatus: true,
		description:        "Should return UUID parameter value correctly",
	},
}

// Test cases for ConvertToShopifyNonPlusProxiesStruct function
var convertToShopifyNonPlusProxyTestCases = []struct {
	inputData          bson.M
	testExpectedOutput *dbModels.ShopifyNonPlusProxy
	description        string
}{
	{
		inputData: bson.M{
			"_id":                 fixedID, // If you want a fixed ID, replace `primitive.NewObjectID()` with a constant.
			"identifier":          "shopifyProxy1",
			"organization_domain": "example.com",
			"group_key":           "group1",
			"tenant_id":           tenantID,
			"customer_id":         policyID,
			"authentication_id":   nil,
			"casb_type":           "type1",
			"status":              true,
			"created_at":          fixedTime,
			"updated_at":          fixedTime,
			"features": bson.M{
				"sso":         true,
				"multi_staff": false,
				"casb":        true,
			},
			"users": []bson.M{
				{
					"username":   "user1",
					"group_name": "group1",
					"password":   "password123",
					"iv_key":     "ivKey1",
				},
			},
		},
		testExpectedOutput: &dbModels.ShopifyNonPlusProxy{
			ID:                 fixedID,
			Identifier:         "shopifyProxy1",
			OrganizationDomain: "example.com",
			GroupKey:           "group1",
			TenantID:           tenantID,
			CustomerID:         policyID,
			AuthenticationID:   nil,
			CasbType:           "type1",
			Status:             true,
			CreatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			UpdatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			Features: dbModels.ShopifyNonPlusFeatures{
				SSO:        true,
				MultiStaff: false,
				Casb:       true,
			},
			Users: []dbModels.ShopifyNonPlusUser{
				{
					Username:  "user1",
					GroupName: "group1",
					Password:  "password123",
					IvKey:     "ivKey1",
				},
			},
		},
		description: "Valid BSON data for ShopifyNonPlusProxy struct",
	},
	{
		inputData: bson.M{
			"_id":                 fixedID,
			"identifier":          "shopifyProxy2",
			"organization_domain": "company.com",
			"group_key":           "group2",
			"tenant_id":           tenantID,
			"customer_id":         customerID,
			"authentication_id":   nil,
			"casb_type":           "type2",
			"status":              false,
			"created_at":          fixedTime,
			"updated_at":          fixedTime,
			"features": bson.M{
				"sso":         false,
				"multi_staff": true,
				"casb":        false,
			},
			"users": []bson.M{
				{
					"username":   "user2",
					"group_name": "group2",
					"password":   "password456",
					"iv_key":     "ivKey2",
				},
			},
		},
		testExpectedOutput: &dbModels.ShopifyNonPlusProxy{
			ID:                 fixedID,
			Identifier:         "shopifyProxy2",
			OrganizationDomain: "company.com",
			GroupKey:           "group2",
			TenantID:           tenantID,
			CustomerID:         customerID,
			AuthenticationID:   nil,
			CasbType:           "type2",
			Status:             false,
			CreatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			UpdatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			Features: dbModels.ShopifyNonPlusFeatures{
				SSO:        false,
				MultiStaff: true,
				Casb:       false,
			},
			Users: []dbModels.ShopifyNonPlusUser{
				{
					Username:  "user2",
					GroupName: "group2",
					Password:  "password456",
					IvKey:     "ivKey2",
				},
			},
		},
		description: "Valid BSON data with false status for ShopifyNonPlusProxy struct",
	},
	{
		inputData: bson.M{
			"_id":                 fixedID,
			"identifier":          "shopifyProxy3",
			"organization_domain": "invalid.com",
			"group_key":           "group3",
			"tenant_id":           tenantID,
			"customer_id":         customerID,
			"authentication_id":   nil,
			"casb_type":           "type3",
			"status":              true,
			"created_at":          fixedTime,
			"updated_at":          fixedTime,
			"features": bson.M{
				"sso":         true,
				"multi_staff": false,
				"casb":        true,
			},
			"users": []bson.M{
				{
					"username":   "user3",
					"group_name": "group3",
					"password":   "password789",
					"iv_key":     "ivKey3",
				},
			},
		},
		testExpectedOutput: &dbModels.ShopifyNonPlusProxy{
			ID:                 fixedID,
			Identifier:         "shopifyProxy3",
			OrganizationDomain: "invalid.com",
			GroupKey:           "group3",
			TenantID:           tenantID,
			CustomerID:         customerID,
			AuthenticationID:   nil,
			CasbType:           "type3",
			Status:             true,
			CreatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			UpdatedAt:          fixedTime, // Replace with fixed time for consistency in tests
			Features: dbModels.ShopifyNonPlusFeatures{
				SSO:        true,
				MultiStaff: false,
				Casb:       true,
			},
			Users: []dbModels.ShopifyNonPlusUser{
				{
					Username:  "user3",
					GroupName: "group3",
					Password:  "password789",
					IvKey:     "ivKey3",
				},
			},
		},
		description: "Valid BSON data with a non-empty proxy identifier",
	},
}

// Test cases for ConvertToCustomerStruct function
var (
	fixedID    = primitive.NewObjectID()
	customerID = primitive.NewObjectID()
	fixedTime  = time.Date(2024, 11, 14, 15, 41, 10, 0, time.UTC)
)

var convertToCustomerStructTestCases = []struct {
	inputBSONData      bson.M
	testExpectedOutput dbModels.Customer
	description        string
}{
	{
		inputBSONData: bson.M{
			"_id":                      fixedID,
			"customer_id":              int32(12345),
			"email":                    "customer@example.com",
			"password":                 "securepassword",
			"apikey":                   "api-key-123",
			"token":                    "token-abc",
			"current_active_tenant_id": "tenant123",
			"usecase_desc":             "E-commerce integration",
			"referer":                  "referral source",
			"status":                   true,
			"created_at":               fixedTime,
			"updated_at":               fixedTime,
			"customer_options":         "option1,option2",
		},
		testExpectedOutput: dbModels.Customer{
			ID:                    fixedID,
			CustomerID:            12345,
			Email:                 "customer@example.com",
			Password:              "securepassword",
			APIKey:                "api-key-123",
			Token:                 "token-abc",
			CurrentActiveTenantID: "tenant123",
			UsecaseDesc:           "E-commerce integration",
			Referer:               "referral source",
			Status:                true,
			CreatedAt:             fixedTime,
			UpdatedAt:             fixedTime,
			CustomerOptions:       "option1,option2",
		},
		description: "Full BSON data with all fields populated should map to Customer struct correctly",
	},
	{
		inputBSONData: bson.M{
			"customer_id": 12345,
			"email":       "partial@example.com",
			"status":      false,
		},
		testExpectedOutput: dbModels.Customer{
			CustomerID: 12345,
			Email:      "partial@example.com",
			Status:     false,
		},
		description: "BSON data with partial fields should correctly map to Customer struct with defaults for missing fields",
	},
}

// Test cases for ConvertToShopifyNonPlusGroupsStruct function
var (
	tenantID = primitive.NewObjectID()
	policyID = primitive.NewObjectID()
)
var convertToShopifyNonPlusGroupsStructTestCases = []struct {
	inputBSONData      bson.M
	testExpectedOutput dbModels.ShopifyNonPlusGroup
	description        string
}{
	{
		inputBSONData: bson.M{
			"identifier":           "group123",
			"description":          "Test group",
			"tenant_id":            tenantID,
			"policy_id":            policyID,
			"app_allowed_list":     []string{"app1", "app2"},
			"app_blocked_list":     []string{"app3"},
			"app_restriction_list": []string{"restricted_app"},
			"status":               true,
			"created_at":           fixedTime,
			"updated_at":           fixedTime,
		},
		testExpectedOutput: dbModels.ShopifyNonPlusGroup{
			Identifier:         "group123",
			Description:        "Test group",
			TenantID:           tenantID,
			PolicyID:           policyID,
			AppAllowedList:     []string{"app1", "app2"},
			AppBlockedList:     []string{"app3"},
			AppRestrictionList: []string{"restricted_app"},
			Status:             true,
			CreatedAt:          fixedTime,
			UpdatedAt:          fixedTime,
		},
		description: "Valid BSON data that correctly maps to a ShopifyNonPlusGroup",
	},
	{
		inputBSONData: bson.M{
			"identifier": "group123",
			"status":     true,
		},
		testExpectedOutput: dbModels.ShopifyNonPlusGroup{
			Identifier: "group123",
			Status:     true,
		},
		description: "BSON data with missing fields (optional fields should be handled)",
	},
	{
		inputBSONData: bson.M{},
		testExpectedOutput: dbModels.ShopifyNonPlusGroup{
			// Empty fields should result in defaults (zero values)
			Status: false, // Default value of status
		},
		description: "BSON data with empty fields should return default values",
	},
}

// Test cases for ReplaceErrorContextValuesInTemplate function
var replaceErrorContextValuesInTemplateTestCases = []struct {
	inputTemplateString string
	errContextMap       map[string]string
	uuid                string
	rcuid               string
	testExpectedOutput  string
	description         string
}{
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "404 Not Found",
			"{{uuid}}":       "12345",
			"{{rcuid}}":      "abcde",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "Error: 404 Not Found, UUID: 12345, RCUID: abcde",
		description:        "Should replace all placeholders with corresponding values",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "500 Internal Server Error",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "Error: 500 Internal Server Error, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:        "Should replace only the {{error_code}} placeholder",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap:       map[string]string{},
		uuid:                "123",
		rcuid:               "456",
		testExpectedOutput:  "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:         "Should return the template string unchanged when the map is empty",
	},
	{
		inputTemplateString: "",
		errContextMap: map[string]string{
			"{{error_code}}": "404 Not Found",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "",
		description:        "Should return an empty string when the template string is empty",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "401 Unauthorized",
			"{{uuid}}":       "98765",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "Error: 401 Unauthorized, UUID: 98765",
		description:        "Should replace multiple placeholders with corresponding values",
	},
	{
		inputTemplateString: "Error: {{error_code}} Error, Code: {{error_code}}",
		errContextMap: map[string]string{
			"{{error_code}}": "404 Not Found",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "Error: 404 Not Found Error, Code: 404 Not Found",
		description:        "Should replace the same placeholder multiple times in the template",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "401 Unauthorized",
		},
		uuid:               "123",
		rcuid:              "456",
		testExpectedOutput: "Error: 401 Unauthorized, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:        "Should replace {{error_code}} and leave other placeholders unchanged",
	},
}

// Test cases for ExtractNonceFromCSP function
var extractNonceFromCSPTestCases = []testCasesStructure{
	// 1. Valid CSP with nonce
	{
		input:              "'nonce-abc123' 'sha256-xyz456'",
		testExpectedOutput: "abc123", // The nonce should be extracted correctly
		description:        "Should extract nonce value from the CSP string",
	},

	// 2. CSP with no nonce
	{
		input:              "'sha256-xyz456'",
		testExpectedOutput: "", // No nonce present, so the result should be an empty string
		description:        "Should return empty string when nonce is not present in the CSP",
	},

	// 3. CSP with multiple nonce values
	{
		input:              "'nonce-abc123' 'nonce-def456' 'sha256-xyz456'",
		testExpectedOutput: "abc123", // The function should return the first nonce found
		description:        "Should return the first nonce found in the CSP string",
	},

	// 4. CSP with nonce and other tokens
	{
		input:              "'nonce-xyz789' 'sha512-xyz789' 'nonce-abc123'",
		testExpectedOutput: "xyz789", // The first nonce should be extracted, ignoring the second one
		description:        "Should correctly extract the first nonce when there are multiple tokens",
	},

	// 5. CSP with nonce but with extra characters
	{
		input:              "'nonce-xyz789xyz789'",
		testExpectedOutput: "xyz789xyz789", // The nonce should be extracted correctly without any trimming errors
		description:        "Should extract nonce even if there are no surrounding quotes around the value",
	},

	// 6. CSP with valid nonce but malformed format (missing 'nonce-' prefix)
	{
		input:              "'xyz123'",
		testExpectedOutput: "", // The function should return an empty string because it's not a valid nonce
		description:        "Should return empty string for invalid nonce format without 'nonce-' prefix",
	},

	// 7. Empty CSP string
	{
		input:              "",
		testExpectedOutput: "", // No nonce in the empty string, so the result should be empty
		description:        "Should return empty string when the CSP string is empty",
	},

	// 8. CSP with a nonce value surrounded by single quotes (edge case)
	{
		input:              "'nonce-12345'",
		testExpectedOutput: "12345", // The nonce should be extracted correctly from quotes
		description:        "Should handle CSP with a nonce surrounded by single quotes",
	},

	// 9. CSP with multiple tokens, but no nonce token
	{
		input:              "'sha256-xyz456' 'sha512-abc123'",
		testExpectedOutput: "", // No nonce present, so should return empty string
		description:        "Should return empty string when no 'nonce-' token is found",
	},
}

// Test cases for ReadFileAsString function
var readFileAsStringTestCases = []testCasesStructure{
	{
		input:              "./utility/_tester/demo.txt",
		testExpectedOutput: "file content",
		description:        "Should read the file content correctly",
	},
	{
		input:              "nonexistentfile.txt",
		testExpectedOutput: "",
		description:        "Should handle error when file path is invalid",
	},
	{
		input:              "",
		testExpectedOutput: "",
		description:        "Should handle empty path",
	},
}

func base64Encode(data []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(data))
}

var decodeResponseBodyTestCases = []struct {
	flow               *proxy.Flow
	headerInfo         *serviceModels.HeaderInfo
	testExpectedOutput []byte
	description        string
	uuid               string
	rcuid              string
}{
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Body: []byte{0x8b, 0x08, 0x12, 0x61, 0x9d, 0x02, 0x4b, 0x13}, // Replace with valid Brotli data
				Header: map[string][]string{
					"Content-Encoding": {"br"},
				},
			},
		},
		headerInfo: &serviceModels.HeaderInfo{
			ContentEncoding: "br",
		},
		testExpectedOutput: base64Encode([]byte("test")), // Expected Base64-encoded output
		description:        "Test Brotli Encoding Decompression",
		uuid:               uuid.NewV4().String(),
		rcuid:              "test-rcuid",
	},
	{
		// Test Case 2: GZIP Encoding (unchanged)
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Body: func() []byte {
					var buf bytes.Buffer
					gzipWriter := gzip.NewWriter(&buf)
					gzipWriter.Write([]byte("test"))
					gzipWriter.Close()
					return buf.Bytes()
				}(),
				Header: map[string][]string{
					"Content-Encoding": {"gzip"},
				},
			},
		},
		headerInfo: &serviceModels.HeaderInfo{
			ContentEncoding: "gzip",
		},
		testExpectedOutput: []byte("test"),
		description:        "Test GZIP Encoding Decompression",
		uuid:               uuid.NewV4().String(),
		rcuid:              "test-rcuid",
	},
	{
		// Test Case 3: No Compression (unchanged)
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Body: []byte("plain response body"),
				Header: map[string][]string{
					"Content-Encoding": {""},
				},
			},
		},
		headerInfo: &serviceModels.HeaderInfo{
			ContentEncoding: "",
		},
		testExpectedOutput: []byte("plain response body"),
		description:        "Test No Compression",
		uuid:               uuid.NewV4().String(),
		rcuid:              "test-rcuid",
	},
}

func SortQueryParams(query string) string {
	// Parse the query string
	values, err := url.ParseQuery(query)
	if err != nil {
		return query // Return original if parsing fails
	}

	// Create a slice of keys for sorting
	var keys []string
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	// Rebuild the query string with sorted keys
	var sortedQuery []string
	for _, key := range keys {
		// Append the key-value pairs
		sortedQuery = append(sortedQuery, key+"="+values.Get(key))
	}

	return strings.Join(sortedQuery, "&")
}
