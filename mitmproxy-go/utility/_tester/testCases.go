package _tester

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/brotli/go/cbrotli"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Test cases for GetClientIp function
var getClientIpTestCases = []testCasesStructure{
	{
		input: &proxy.Flow{
			Request: &proxy.Request{
				Header: map[string][]string{"X-Forwarded-For": {"192.168.0.1"}},
			},
		},
		testExpectedOutput: "192.168.0.1",
		description:        "Should return the X-Forwarded-For IP address",
	},
	{
		input: &proxy.Flow{
			Request: &proxy.Request{
				Header: map[string][]string{"X-Forwarded-For": {"10.1.1.1"}},
			},
		},
		testExpectedOutput: "10.1.1.1",
		description:        "Should return the single X-Forwarded-For IP",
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
		input:              map[string]string{},
		testExpectedOutput: "",
		description:        "Should return an empty string when no cookies are provided",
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
	testInput          UpdateQueryParamInputCaseStructure
	testExpectedOutput string
	testExpectedStatus bool
	description        string
}{
	{
		inputEncodedStr: "name=John&age=25",
		key:             "name",
		newValue:        "Alice",
		uuid:            "123",
		rcuid:           "456",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "name=John&age=25",
			key:             "name",
			newValue:        "Alice",
			uuid:            "123",
			rcuid:           "456",
		},
		testExpectedOutput: "name=Alice&age=25",
		testExpectedStatus: true,
		description:        "Should update an existing query parameter",
	},
	{
		inputEncodedStr: "user=Bob&role=admin",
		key:             "role",
		newValue:        "user",
		uuid:            "789",
		rcuid:           "101",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "user=Bob&role=admin",
			key:             "role",
			newValue:        "user",
			uuid:            "789",
			rcuid:           "101",
		},
		testExpectedOutput: "user=Bob&role=user",
		testExpectedStatus: true,
		description:        "Should update an existing query parameter with new value",
	},
	{
		inputEncodedStr: "search=hello&query=world",
		key:             "query",
		newValue:        "universe",
		uuid:            "102",
		rcuid:           "103",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "search=hello&query=world",
			key:             "query",
			newValue:        "universe",
			uuid:            "102",
			rcuid:           "103",
		},
		testExpectedOutput: "search=hello&query=universe",
		testExpectedStatus: true,
		description:        "Should update the query parameter value when present",
	},
	{
		inputEncodedStr: "search=hello&query=world",
		key:             "nonexistent",
		newValue:        "value",
		uuid:            "104",
		rcuid:           "105",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "search=hello&query=world",
			key:             "nonexistent",
			newValue:        "value",
			uuid:            "104",
			rcuid:           "105",
		},
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return an empty result when the key is not found",
	},
	{
		inputEncodedStr: "search=hello&query=world",
		key:             "query",
		newValue:        "",
		uuid:            "106",
		rcuid:           "107",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "search=hello&query=world",
			key:             "query",
			newValue:        "",
			uuid:            "106",
			rcuid:           "107",
		},
		testExpectedOutput: "search=hello&query=",
		testExpectedStatus: true,
		description:        "Should handle updating with an empty value",
	},
	{
		inputEncodedStr: "user=John&role=admin&uuid=abc123",
		key:             "uuid",
		newValue:        "def456",
		uuid:            "108",
		rcuid:           "109",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "user=John&role=admin&uuid=abc123",
			key:             "uuid",
			newValue:        "def456",
			uuid:            "108",
			rcuid:           "109",
		},
		testExpectedOutput: "user=John&role=admin&uuid=def456",
		testExpectedStatus: true,
		description:        "Should handle UUID as a query parameter correctly",
	},
	{
		inputEncodedStr: "",
		key:             "key1",
		newValue:        "value1",
		uuid:            "110",
		rcuid:           "111",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "",
			key:             "key1",
			newValue:        "value1",
			uuid:            "110",
			rcuid:           "111",
		},
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return empty for empty query string",
	},
	{
		inputEncodedStr: "key1=value1",
		key:             "key1",
		newValue:        "value2",
		uuid:            "112",
		rcuid:           "113",
		testInput: UpdateQueryParamInputCaseStructure{
			inputEncodedStr: "key1=value1",
			key:             "key1",
			newValue:        "value2",
			uuid:            "112",
			rcuid:           "113",
		},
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
	testInput          GetQueryParamInputCaseStructure
	testExpectedOutput string
	testExpectedStatus bool
	description        string
}{
	{
		inputEncodedStr: "name=John&age=25",
		key:             "name",
		uuid:            "123",
		rcuid:           "456",
		testInput: GetQueryParamInputCaseStructure{
			inputEncodedStr: "name=John&age=25",
			key:             "name",
			uuid:            "123",
			rcuid:           "456",
		},
		testExpectedOutput: "John",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'name'",
	},
	{
		inputEncodedStr: "user=Bob&role=admin",
		key:             "role",
		uuid:            "789",
		rcuid:           "101",
		testInput: GetQueryParamInputCaseStructure{
			inputEncodedStr: "user=Bob&role=admin",
			key:             "role",
			uuid:            "789",
			rcuid:           "101",
		},
		testExpectedOutput: "admin",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'role'",
	},
	{
		inputEncodedStr: "search=hello&query=world",
		key:             "query",
		uuid:            "102",
		rcuid:           "103",
		testInput: GetQueryParamInputCaseStructure{
			inputEncodedStr: "search=hello&query=world",
			key:             "query",
			uuid:            "102",
			rcuid:           "103",
		},
		testExpectedOutput: "world",
		testExpectedStatus: true,
		description:        "Should return value of existing parameter 'query'",
	},
	{
		inputEncodedStr: "search=hello&query=world",
		key:             "nonexistent",
		uuid:            "104",
		rcuid:           "105",
		testInput: GetQueryParamInputCaseStructure{
			inputEncodedStr: "search=hello&query=world",
			key:             "nonexistent",
			uuid:            "104",
			rcuid:           "105",
		},
		testExpectedOutput: "",
		testExpectedStatus: false,
		description:        "Should return empty result for nonexistent parameter",
	},
	{
		inputEncodedStr: "user=John&role=admin&uuid=abc123",
		key:             "uuid",
		uuid:            "108",
		rcuid:           "109",
		testInput: GetQueryParamInputCaseStructure{
			inputEncodedStr: "user=John&role=admin&uuid=abc123",
			key:             "uuid",
			uuid:            "108",
			rcuid:           "109",
		},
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
	testInput           ReplaceErrorContextValuesInTemplateInputCaseStructure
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
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
			errContextMap: map[string]string{
				"{{error_code}}": "404 Not Found",
				"{{uuid}}":       "12345",
				"{{rcuid}}":      "abcde",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "Error: 404 Not Found, UUID: 12345, RCUID: abcde",
		description:        "Should replace all placeholders with corresponding values",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "500 Internal Server Error",
		},
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
			errContextMap: map[string]string{
				"{{error_code}}": "500 Internal Server Error",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "Error: 500 Internal Server Error, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:        "Should replace only the {{error_code}} placeholder",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap:       map[string]string{},
		uuid:                "123",
		rcuid:               "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
			errContextMap:       map[string]string{},
			uuid:                "123",
			rcuid:               "456",
		},
		testExpectedOutput: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:        "Should return the template string unchanged when the map is empty",
	},
	{
		inputTemplateString: "",
		errContextMap: map[string]string{
			"{{error_code}}": "404 Not Found",
		},
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "",
			errContextMap: map[string]string{
				"{{error_code}}": "404 Not Found",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "",
		description:        "Should return an empty string when the template string is empty",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "401 Unauthorized",
			"{{uuid}}":       "98765",
		},
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}",
			errContextMap: map[string]string{
				"{{error_code}}": "401 Unauthorized",
				"{{uuid}}":       "98765",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "Error: 401 Unauthorized, UUID: 98765",
		description:        "Should replace multiple placeholders with corresponding values",
	},
	{
		inputTemplateString: "Error: {{error_code}} Error, Code: {{error_code}}",
		errContextMap: map[string]string{
			"{{error_code}}": "404 Not Found",
		},
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}} Error, Code: {{error_code}}",
			errContextMap: map[string]string{
				"{{error_code}}": "404 Not Found",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "Error: 404 Not Found Error, Code: 404 Not Found",
		description:        "Should replace the same placeholder multiple times in the template",
	},
	{
		inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
		errContextMap: map[string]string{
			"{{error_code}}": "401 Unauthorized",
		},
		uuid:  "123",
		rcuid: "456",
		testInput: ReplaceErrorContextValuesInTemplateInputCaseStructure{
			inputTemplateString: "Error: {{error_code}}, UUID: {{uuid}}, RCUID: {{rcuid}}",
			errContextMap: map[string]string{
				"{{error_code}}": "401 Unauthorized",
			},
			uuid:  "123",
			rcuid: "456",
		},
		testExpectedOutput: "Error: 401 Unauthorized, UUID: {{uuid}}, RCUID: {{rcuid}}",
		description:        "Should replace {{error_code}} and leave other placeholders unchanged",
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
	uuid               string
	rcuid              string
	testInput          DecodeResponseBodyInputCaseStructure
	testExpectedOutput []byte
	description        string
}{
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Body: func() []byte {
					var buf bytes.Buffer
					writer := cbrotli.NewWriter(&buf, cbrotli.WriterOptions{Quality: 11})
					writer.Write([]byte("test"))
					writer.Close()
					return buf.Bytes()
				}(),
				Header: map[string][]string{
					"Content-Encoding": {"br"},
				},
			},
		},
		headerInfo: &serviceModels.HeaderInfo{
			ContentEncoding: "br",
		},
		uuid:  "test-uuid",
		rcuid: "test-rcuid",

		testInput: DecodeResponseBodyInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Body: func() []byte {
						var buf bytes.Buffer
						writer := cbrotli.NewWriter(&buf, cbrotli.WriterOptions{Quality: 11})
						writer.Write([]byte("test"))
						writer.Close()
						return buf.Bytes()
					}(),
					Header: map[string][]string{
						"Content-Encoding": {"br"},
					},
				},
			},
			headerInfo: &serviceModels.HeaderInfo{
				ContentEncoding: "br",
			},
			uuid:  "test-uuid",
			rcuid: "test-rcuid",
		},
		testExpectedOutput: []byte("test"),
		description:        "Test Brotli Encoding Decompression",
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
		uuid:  "test-uuid",
		rcuid: "test-rcuid",

		testInput: DecodeResponseBodyInputCaseStructure{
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
			uuid:  "test-uuid",
			rcuid: "test-rcuid",
		},
		testExpectedOutput: []byte("test"),
		description:        "Test GZIP Encoding Decompression",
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
		uuid:  "test-uuid",
		rcuid: "test-rcuid",

		testInput: DecodeResponseBodyInputCaseStructure{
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
			uuid:  "test-uuid",
			rcuid: "test-rcuid",
		},
		testExpectedOutput: []byte("plain response body"),
		description:        "Test No Compression",
	},
}

func gzipEncode(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Brotli encoding function
func encodeBrotli(data []byte) []byte {
	encodedBytes, _ := cbrotli.Encode(data, cbrotli.WriterOptions{})
	return encodedBytes
}

// GZIP encoding function
func encodeGzip(data []byte) []byte {
	encodedBytes, _ := gzipEncode(data)
	return encodedBytes
}

func mustEncode(input []byte) []byte {
	encoded, err := cbrotli.Encode(input, cbrotli.WriterOptions{})
	if err != nil {
		panic(fmt.Sprintf("Encoding failed during test setup: %v", err))
	}
	return encoded
}

// Test cases
var reEncodeResponseBodyTestCases = []struct {
	description           string
	flow                  *proxy.Flow
	responseBytes         []byte
	headerInfo            *serviceModels.HeaderInfo
	uuid                  string
	rcuid                 string
	testInput             ReEncodeResponseBodyInputCaseStructure
	testExpectedOutput    []byte
	expectedErrorOccurred bool
}{
	{
		description:   "Valid Brotli Encoding",
		flow:          &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
		responseBytes: []byte("Hello, World!"),
		headerInfo:    &serviceModels.HeaderInfo{ContentEncoding: "br", ContentLength: new(int64)},
		uuid:          "test-uuid-1",
		rcuid:         "test-rcuid-1",
		testInput: ReEncodeResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
			responseBytes: []byte("Hello, World!"),
			headerInfo:    &serviceModels.HeaderInfo{ContentEncoding: "br", ContentLength: new(int64)},
			uuid:          "test-uuid-1",
			rcuid:         "test-rcuid-1",
		},
		testExpectedOutput:    mustEncode([]byte("Hello, World!")), // Mock Brotli output
		expectedErrorOccurred: false,
	},
	// {
	// 	description:           "Simulated Gzip Encoding Error",
	// 	flow:                  &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
	// 	responseBytes:         []byte("Data"),
	// 	headerInfo:            &serviceModels.HeaderInfo{ContentEncoding: "gzip", ContentLength: new(int64)},
	// 	uuid:                  "test-uuid-2", // Use UUID to trigger error simulation in the function
	// 	rcuid:                 "test-rcuid-2",
	// 	testInput: ReEncodeResponseBodyInputCaseStructure{
	// 		flow:                  &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
	// 		responseBytes:         []byte("Data"),
	// 		headerInfo:            &serviceModels.HeaderInfo{ContentEncoding: "gzip", ContentLength: new(int64)},
	// 		uuid:                  "test-uuid-2", // Use UUID to trigger error simulation in the function
	// 		rcuid:                 "test-rcuid-2",
	// 	},
	// 	testExpectedOutput:    []byte("Data"), // Simulated error should produce nil output
	// 	expectedErrorOccurred: false,
	// },
	{
		description:   "No Encoding Required",
		flow:          &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
		responseBytes: []byte("No Encoding"),
		headerInfo:    &serviceModels.HeaderInfo{ContentEncoding: "", ContentLength: new(int64)},
		uuid:          "test-uuid-3",
		rcuid:         "test-rcuid-3",
		testInput: ReEncodeResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{Header: make(http.Header)}},
			responseBytes: []byte("No Encoding"),
			headerInfo:    &serviceModels.HeaderInfo{ContentEncoding: "", ContentLength: new(int64)},
			uuid:          "test-uuid-3",
			rcuid:         "test-rcuid-3",
		},
		testExpectedOutput:    []byte("No Encoding"), // No transformation
		expectedErrorOccurred: false,
	},
}

var TestCasesextractNonceFromCSP = []struct {
	flow               *proxy.Flow
	uuid               string
	rcuid              string
	testExpectedOutput string
	description        string
}{
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-12345'"},
				},
			},
		},
		uuid:               "test-uuid-1",
		rcuid:              "test-rcuid-1",
		testExpectedOutput: "12345",
		description:        "Valid nonce extracted from CSP header",
	},
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-67890'"},
				},
			},
		},
		uuid:               "test-uuid-2",
		rcuid:              "test-rcuid-2",
		testExpectedOutput: "67890",
		description:        "Valid nonce extracted from CSP header with different value",
	},
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'sha256-xyz'"},
				},
			},
		},
		uuid:               "test-uuid-3",
		rcuid:              "test-rcuid-3",
		testExpectedOutput: "",
		description:        "No nonce found in CSP header",
	},
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{},
			},
		},
		uuid:               "test-uuid-4",
		rcuid:              "test-rcuid-4",
		testExpectedOutput: "",
		description:        "No Content-Security-Policy header present",
	},
	{
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-abc123' 'nonce-xyz789'"},
				},
			},
		},
		uuid:               "test-uuid-5",
		rcuid:              "test-rcuid-5",
		testExpectedOutput: "abc123", // Test case assumes we take the first nonce
		description:        "Multiple nonces in CSP header, first nonce extracted",
	},
}

var GetApplicationNonceTestCases = []struct {
	description        string
	casbApp            string
	flow               *proxy.Flow
	testExpectedOutput string
	uuid               string
	rcuid              string
}{
	{
		description: "office365 with valid SharePoint URL",
		casbApp:     "office365",
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "contoso.sharepoint.com",
					Path: "/:p:/documents/123",
				},
			},
			Response: &proxy.Response{
				Header: http.Header{
					"Request-Id": []string{"sharepoint-nonce-123"},
				},
			},
		},
		testExpectedOutput: "sharepoint-nonce-123",
		uuid:               "test-uuid-1",
		rcuid:              "test-rcuid-1",
	},
	{
		description: "office365 with valid CSP nonce extraction",
		casbApp:     "office365",
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "outlook.office.com",
				},
			},
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-abc123'"},
				},
			},
		},
		testExpectedOutput: "abc123",
		uuid:               "test-uuid-2",
		rcuid:              "test-rcuid-2",
	},
	{
		description: "google app with valid CSP nonce extraction",
		casbApp:     "google",
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "google.com",
				},
			},
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-xyz456'"},
				},
			},
		},
		testExpectedOutput: "xyz456",
		uuid:               "test-uuid-3",
		rcuid:              "test-rcuid-3",
	},
	{
		description: "atlassian app with valid CSP nonce extraction",
		casbApp:     "atlassian",
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "jira.atlassian.com",
				},
			},
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-def789'"},
				},
			},
		},
		testExpectedOutput: "def789",
		uuid:               "test-uuid-4",
		rcuid:              "test-rcuid-4",
	},
	{
		description: "unsupported casbApp should fallback to CSP extraction",
		casbApp:     "otherApp",
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "somehost.com",
				},
			},
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Security-Policy": []string{"default-src 'self'; script-src 'nonce-ghi012'"},
				},
			},
		},
		testExpectedOutput: "ghi012",
		uuid:               "test-uuid-5",
		rcuid:              "test-rcuid-5",
	},
}

func int64Ptr(i int64) *int64 {
	return &i
}

var UpdateContentLengthTestCases = []struct {
	description        string
	flow               *proxy.Flow
	contentLength      *int64
	uuid               string
	rcuid              string
	testInput          UpdateContentLengthInputCaseStructure
	testExpectedOutput string
}{
	{
		description: "contentLength is greater than 0",
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{},
			},
		},
		contentLength: int64Ptr(1234),
		uuid:          "test-uuid-1",
		rcuid:         "test-rcuid-1",
		testInput: UpdateContentLengthInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Header: http.Header{},
				},
			},
			contentLength: int64Ptr(1234),
			uuid:          "test-uuid-1",
			rcuid:         "test-rcuid-1",
		},
		testExpectedOutput: "1234",
	},
	{
		description: "contentLength is 0",
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{},
			},
		},
		contentLength: int64Ptr(0),
		uuid:          "test-uuid-2",
		rcuid:         "test-rcuid-2",
		testInput: UpdateContentLengthInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Header: http.Header{},
				},
			},
			contentLength: int64Ptr(0),
			uuid:          "test-uuid-2",
			rcuid:         "test-rcuid-2",
		},
		testExpectedOutput: "",
	},
	{
		description: "contentLength is negative",
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{},
			},
		},
		contentLength: int64Ptr(-1),
		uuid:          "test-uuid-3",
		rcuid:         "test-rcuid-3",
		testInput: UpdateContentLengthInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Header: http.Header{},
				},
			},
			contentLength: int64Ptr(-1),
			uuid:          "test-uuid-3",
			rcuid:         "test-rcuid-3",
		},
		testExpectedOutput: "",
	},
	{
		description: "contentLength is set, but flow header already has a content-length",
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{
					"Content-Length": []string{"5000"},
				},
			},
		},
		contentLength: int64Ptr(1234),
		uuid:          "test-uuid-4",
		rcuid:         "test-rcuid-4",
		testInput: UpdateContentLengthInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Header: http.Header{
						"Content-Length": []string{"5000"},
					},
				},
			},
			contentLength: int64Ptr(1234),
			uuid:          "test-uuid-4",
			rcuid:         "test-rcuid-4",
		},
		testExpectedOutput: "1234", // It should overwrite the existing header value
	},
	{
		description: "contentLength is set with an empty response header",
		flow: &proxy.Flow{
			Response: &proxy.Response{
				Header: http.Header{},
			},
		},
		contentLength: int64Ptr(4321),
		uuid:          "test-uuid-5",
		rcuid:         "test-rcuid-5",
		testInput: UpdateContentLengthInputCaseStructure{
			flow: &proxy.Flow{
				Response: &proxy.Response{
					Header: http.Header{},
				},
			},
			contentLength: int64Ptr(4321),
			uuid:          "test-uuid-5",
			rcuid:         "test-rcuid-5",
		},
		testExpectedOutput: "4321", // The Content-Length header should be set to the value
	},
}

var UpdateResponseBodyTestCases = []struct {
	description           string
	flow                  *proxy.Flow
	encodedBytes          []byte
	contentLength         *int64
	uuid                  string
	rcuid                 string
	testInput             UpdateResponseBodyInputCaseStructure
	expectedBody          []byte
	expectedContentLength int64
}{
	{
		description:   "Valid Content",
		flow:          &proxy.Flow{Response: &proxy.Response{}},
		encodedBytes:  []byte("Hello, World!"),
		contentLength: new(int64),
		uuid:          "test-uuid-1",
		rcuid:         "test-rcuid-1",
		testInput: UpdateResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{}},
			encodedBytes:  []byte("Hello, World!"),
			contentLength: new(int64),
			uuid:          "test-uuid-1",
			rcuid:         "test-rcuid-1",
		},
		expectedBody:          []byte("Hello, World!"),
		expectedContentLength: 13,
	},
	{
		description:   "Empty Content",
		flow:          &proxy.Flow{Response: &proxy.Response{}},
		encodedBytes:  []byte(""),
		contentLength: new(int64),
		uuid:          "test-uuid-2",
		rcuid:         "test-rcuid-2",
		testInput: UpdateResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{}},
			encodedBytes:  []byte(""),
			contentLength: new(int64),
			uuid:          "test-uuid-2",
			rcuid:         "test-rcuid-2",
		},
		expectedBody:          []byte(""),
		expectedContentLength: 0,
	},
	{
		description:   "Content with Special Characters",
		flow:          &proxy.Flow{Response: &proxy.Response{}},
		encodedBytes:  []byte("\x00\x01\x02\x03"),
		contentLength: new(int64),
		uuid:          "test-uuid-3",
		rcuid:         "test-rcuid-3",
		testInput: UpdateResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{}},
			encodedBytes:  []byte("\x00\x01\x02\x03"),
			contentLength: new(int64),
			uuid:          "test-uuid-3",
			rcuid:         "test-rcuid-3",
		},
		expectedBody:          []byte("\x00\x01\x02\x03"),
		expectedContentLength: 4,
	},
	{
		description:   "Large Content",
		flow:          &proxy.Flow{Response: &proxy.Response{}},
		encodedBytes:  []byte(strings.Repeat("A", 1024)), // 1 KB of 'A'
		contentLength: new(int64),
		uuid:          "test-uuid-4",
		rcuid:         "test-rcuid-4",
		testInput: UpdateResponseBodyInputCaseStructure{
			flow:          &proxy.Flow{Response: &proxy.Response{}},
			encodedBytes:  []byte(strings.Repeat("A", 1024)), // 1 KB of 'A'
			contentLength: new(int64),
			uuid:          "test-uuid-4",
			rcuid:         "test-rcuid-4",
		},
		expectedBody:          []byte(strings.Repeat("A", 1024)),
		expectedContentLength: 1024,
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
