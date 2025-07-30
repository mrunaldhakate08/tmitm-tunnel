package _tester

var getRequestTestCases = []struct {
	url                string
	query              map[interface{}]interface{}
	headers            map[interface{}]interface{}
	description        string
	testInput 		   GetRequestInputCaseStructure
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
		testInput: GetRequestInputCaseStructure{
			url: "https://store.xecurify.com/vipccwservices/getuser.php",
			query: map[interface{}]interface{}{
				"email": "rohit@gmail.com",
			},
			headers: map[interface{}]interface{}{
				"Content-Type": "application/x-www-form-urlencoded",
			},
		},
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
		testInput: GetRequestInputCaseStructure{
			url: "",
			query: map[interface{}]interface{}{
				"email": "rohit@gmail.com",
			},
			headers: map[interface{}]interface{}{
				"Content-Type": "application/x-www-form-urlencoded",
			},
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
		testInput: GetRequestInputCaseStructure{
			url:   "https://store.xecurify.com/vipccwservices/getuser.php",
			query: map[interface{}]interface{}{}, // Empty query map
			headers: map[interface{}]interface{}{
				"Content-Type": "application/x-www-form-urlencoded",
			},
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
		headers: map[interface{}]interface{}{},
		testInput: GetRequestInputCaseStructure{
			url: "https://store.xecurify.com/vipccwservices/getuser.php",
			query: map[interface{}]interface{}{
				"email": "rohit@gmail.com",
			},
			headers: map[interface{}]interface{}{},
		},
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
	testInput		   PostRequestInputCaseStructure
	testExpectedOutput []byte
	expectError        bool
}{
	{
		// Test Case 1: Successful POST request with valid URL, payload, and headers
		url:                "https://jsonplaceholder.typicode.com/posts",
		payload:            []byte(`{"title": "foo", "body": "bar", "userId": 1}`),
		headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		description:        "Valid POST request with JSON body and headers",
		testInput: PostRequestInputCaseStructure{
			url:                "https://jsonplaceholder.typicode.com/posts",
			payload:            []byte(`{"title": "foo", "body": "bar", "userId": 1}`),
			headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		},
		testExpectedOutput: []byte(`{"title": "foo","body": "bar","userId": 1,"id": 101}`),
		expectError:        false,
	},
	{
		// Test Case 2: Test with empty payload
		url:                "https://jsonplaceholder.typicode.com/posts",
		payload:            []byte(``),
		headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		description:        "POST request with empty payload",
		testInput: PostRequestInputCaseStructure{
			url:                "https://jsonplaceholder.typicode.com/posts",
			payload:            []byte(``),
			headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		},
		testExpectedOutput: []byte(`{"id": 101}`), // Expected response output
		expectError:        false,
	},
	{
		// Test Case 3: Test with no headers provided
		url:                "https://jsonplaceholder.typicode.com/posts",
		payload:            []byte(`{"title": "foo", "body": "bar", "userId": 1}`),
		headers:            map[interface{}]interface{}{},
		description:        "POST request with no headers",
		testInput: PostRequestInputCaseStructure{
			url:                "https://jsonplaceholder.typicode.com/posts",
			payload:            []byte(`{"title": "foo", "body": "bar", "userId": 1}`),
			headers:            map[interface{}]interface{}{},
		},
		testExpectedOutput: []byte(`{"id": 101}`), // Expected response output
		expectError:        false,
	},
	{
		// Test Case 4: Test with response containing a successful status and JSON data
		url:                "https://jsonplaceholder.typicode.com/posts/1",
		payload:            []byte(``),
		headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		description:        "GET request with valid response",
		testInput: PostRequestInputCaseStructure{
			url:                "https://jsonplaceholder.typicode.com/posts/1",
			payload:            []byte(``),
			headers:            map[interface{}]interface{}{"Content-Type": "application/json"},
		},
		testExpectedOutput: []byte(`{}`),
		expectError:        false,
	},
}
