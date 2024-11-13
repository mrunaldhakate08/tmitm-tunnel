package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"net/http"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Test cases for getUserEmail function
var getUserEmailTestCases = []testCasesStructure{
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {"MOPROXY-USER-EMAIL=user@example.com"}}},
		testExpectedOutput: "User Email : user@example.com",
		description:        "Should return the email extracted from the cookie",
	},
	{
		input:              &http.Request{Header: map[string][]string{"Cookie": {}}}, // No cookie
		testExpectedOutput: "MOPROXY-USER-EMAIL - Cookie Value is not passed in this request!",
		description:        "Should handle missing cookie gracefully",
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
		description:        "Should parse cookie string into a map",
	},
	{
		input:              "user=Alice; token=xyz123; lang=en",
		testExpectedOutput: map[string]string{"user": "Alice", "token": "xyz123", "lang": "en"},
		description:        "Should handle multiple key-value pairs correctly",
	},
	{
		input:              "empty=",
		testExpectedOutput: map[string]string{"empty": ""},
		description:        "Should handle empty values correctly",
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
		input:              map[string]string{"user": "Alice", "token": "xyz123"},
		testExpectedOutput: "user=Alice; token=xyz123",
		description:        "Should handle multiple key-value pairs correctly",
	},
}

// Test cases for ConvertStringToObjectId function
var convertStringToObjectIdTestCases = []testCasesStructure{
	{
		input:              "605c72ef1532073d9c9f8f7f", // Example valid ObjectID
		testExpectedOutput: primitive.ObjectID{},       // Replace with expected ObjectID
		description:        "Should convert string to ObjectID",
	},
	{
		input:              "invalid-object-id",
		testExpectedOutput: primitive.ObjectID{},
		description:        "Should return empty ObjectID for invalid string",
	},
}

// Test cases for UpdateQueryParam function
var updateQueryParamTestCases = []testCasesStructure{
	{
		input: map[string]string{
			"encodedStr": "key1=value1&key2=value2",
			"key":        "key1",
			"newValue":   "newValue1",
		},
		testExpectedOutput: "key1=newValue1&key2=value2",
		description:        "Should update the query parameter",
	},
	{
		input: map[string]string{
			"encodedStr": "key1=value1&key2=value2&key3=value3",
			"key":        "key2",
			"newValue":   "updatedValue2",
		},
		testExpectedOutput: "key1=value1&key2=updatedValue2&key3=value3",
		description:        "Should update middle query parameter without affecting others",
	},
}

// Test cases for GetQueryParam function
var getQueryParamTestCases = []testCasesStructure{
	{
		input: map[string]string{
			"encodedStr": "key1=value1&key2=value2",
			"key":        "key1",
		},
		testExpectedOutput: "value1",
		description:        "Should retrieve the value for the given query parameter",
	},
	{
		input: map[string]string{
			"encodedStr": "key1=value1&key2=value2",
			"key":        "nonexistentKey",
		},
		testExpectedOutput: "",
		description:        "Should return an empty string if the query parameter does not exist",
	},
}

// Test cases for ConvertToShopifyNonPlusProxiesStruct function
var convertToShopifyNonPlusProxiesStructTestCases = []testCasesStructure{
	{
		input: bson.M{
			"identifier":          "proxy1",
			"organization_domain": "example.com",
		},
		testExpectedOutput: &dbModels.ShopifyNonPlusProxy{
			Identifier:         "proxy1",
			OrganizationDomain: "example.com",
		},
		description: "Should convert bson.M to ShopifyNonPlusProxy struct",
	},
}

// Test cases for ConvertToCustomerStruct function
var convertToCustomerStructTestCases = []testCasesStructure{
	{
		input: bson.M{
			"customer_id": 1,
			"email":       "customer1@example.com",
			"password":    "password123",
			"status":      true,
		},
		testExpectedOutput: dbModels.Customer{
			CustomerID: 1,
			Email:      "customer1@example.com",
			Password:   "password123",
			Status:     true,
		},
		description: "Should convert bson.M to Customer struct",
	},
}

// Test cases for ConvertToShopifyNonPlusGroupsStruct function
var convertToShopifyNonPlusGroupsStructTestCases = []testCasesStructure{
	{
		input: bson.M{
			"identifier":  "group1",
			"description": "This is a test group",
			"status":      true,
		},
		testExpectedOutput: dbModels.ShopifyNonPlusGroup{
			Identifier:  "group1",
			Description: "This is a test group",
			Status:      true,
		},
		description: "Should convert bson.M to ShopifyNonPlusGroup struct",
	},
}

// Test cases for ReplaceErrorContextValuesInTemplate function
var replaceErrorContextValuesInTemplateTestCases = []testCasesStructure{
	{
		input: map[string]interface{}{
			"templateString": "Error: {uuid}, Context: {rcuid}",
			"errContextMap":  map[string]string{"{uuid}": "1234-5678", "{rcuid}": "abcd-efgh"},
		},
		testExpectedOutput: "Error: 1234-5678, Context: abcd-efgh",
		description:        "Should replace placeholders with actual values from the context map",
	},
}

// Test cases for ExtractNonceFromCSP function
var extractNonceFromCSPTestCases = []testCasesStructure{
	{
		input:              "'nonce-abc123' 'sha256-xyz456'",
		testExpectedOutput: "abc123",
		description:        "Should extract nonce value from the CSP string",
	},
	{
		input:              "'sha256-xyz456'",
		testExpectedOutput: "",
		description:        "Should return empty string when nonce is not present in the CSP",
	},
}

// Test cases for ReadFileAsString function
var readFileAsStringTestCases = []testCasesStructure{
	{
		input:              "/utility/_tester/demo.txt",
		testExpectedOutput: "file content",
		description:        "Should read the file content correctly",
	},
	{
		input:              "/utility/_tester/demo.txt",
		testExpectedOutput: "",
		description:        "Should handle error when file path is invalid",
	},
}
