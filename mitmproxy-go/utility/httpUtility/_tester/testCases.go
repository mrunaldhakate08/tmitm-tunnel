package _tester

var getRequestTestCases = []struct {
	url                string
	query              map[interface{}]interface{}
	headers            map[interface{}]interface{}
	description        string
	testExpectedOutput []byte
	testReceivedOutput []byte
}{
	// Test Case 1: Valid Inputs
	{

		url: "https://store.xecurify.com/vipccwservices/getuser.php",
		query: map[interface{}]interface{}{
			"email": "rohit@gmail.com",
		},
		headers: map[interface{}]interface{}{
			"Content-Type": "application/x-www-form-urlencoded",
		},

		description:        "Valid request with URL, query, and headers",
		testExpectedOutput: []byte(`{"status":true}`), // Expected JSON response as bytes
		testReceivedOutput: []byte{},
	},
	// Test Case 2: Empty URL
	{

		url: "",
		query: map[interface{}]interface{}{
			"email": "rohit@gmail.com",
		},
		headers: map[interface{}]interface{}{
			"Content-Type": "application/x-www-form-urlencoded",
		},

		description:        "Request with empty URL, expecting an error response",
		testExpectedOutput: nil, // Likely an error, so expected output can be nil or empty
		testReceivedOutput: []byte{},
	},
	// Test Case 3: Empty Query Parameters
	{

		url:   "https://store.xecurify.com/vipccwservices/getuser.php",
		query: map[interface{}]interface{}{}, // Empty query map
		headers: map[interface{}]interface{}{
			"Content-Type": "application/x-www-form-urlencoded",
		},

		description:        "Request with empty query parameters, expecting a valid JSON response",
		testExpectedOutput: []byte(`{"status":true}`),
		testReceivedOutput: []byte{},
	},
	// Test Case 4: Empty Headers
	{

		url: "https://store.xecurify.com/vipccwservices/getuser.php",
		query: map[interface{}]interface{}{
			"email": "rohit@gmail.com",
		},
		headers: map[interface{}]interface{}{}, // Empty headers map

		description:        "Request with empty headers, expecting a valid JSON response",
		testExpectedOutput: []byte(`{"status":true}`),
		testReceivedOutput: []byte{},
	},
}

var postRequestTestCases = []struct {
	url                string
	payload            []byte
	headers            map[interface{}]interface{}
	description        string
	testExpectedOutput []byte
	expectError        bool
}{
	{
		url:     "https://local.miniorange.net/api/generate-obfuscated-code",
		payload: []byte(`{"data": "mo-cr.js"}`),
		headers: map[interface{}]interface{}{
			"Authorization": "ZTEyb0kyMjgyekI3ZHNnMTIzNGWWNzYXVh",
			"Content-Type":  "application/json",
		},
		description:        "Valid request to obfuscate JavaScript file",
		testExpectedOutput: []byte(`{"status":"success","data":"obfuscated-code-content"}`),
		expectError:        false,
	},
	{
		url:                "",
		payload:            []byte(`{"data": "invalid"}`),
		headers:            map[interface{}]interface{}{},
		description:        "Invalid URL to check error handling",
		testExpectedOutput: nil,
		expectError:        true,
	},
	{
		url:     "https://proxy.miniorange.com/internal/api/generate-access-jwt",
		payload: []byte(`{"tid": "12345", "application_name": "TestApp", "group_name": "TestGroup"}`),
		headers: map[interface{}]interface{}{
			"Authorization": "ZTEyb0kyMjgyekI3ZHNnMTIzNGWWNzYXVh",
			"Content-Type":  "application/json",
		},
		description: "Valid request to generate access JWT",
		testExpectedOutput: []byte(`{
			"status": "success",
			"data": {
				"jwt_token": "mocked-jwt-token"
			}
		}`),
		expectError: false,
	},
	{
		url:     "https://proxy.miniorange.com/internal/api/generate-access-jwt",
		payload: []byte(`{"tid": "invalid-tenant", "application_name": "TestApp", "group_name": "TestGroup"}`),
		headers: map[interface{}]interface{}{
			"Authorization": "ZTEyb0kyMjgyekI3ZHNnMTIzNGWWNzYXVh",
			"Content-Type":  "application/json",
		},
		description: "Invalid tenant ID to test error handling",
		testExpectedOutput: []byte(`{
			"status": "error",
			"message": "Invalid tenant ID"
		}`),
		expectError: true,
	},
}
