package _tester

var testCases = []testCasesStructure{
	{
		"apiURL": "https://api.example.com/api/generate-obfuscated-code",
		"reqBody": "{\"data\": \"file123.txt\"}",
		"apiHeaders": {},
		"testExpectedOutput": "{\"status\": \"success\", \"message\": \"Data submitted successfully\"}",
		"testReceivedOutput": "Expected to match the API's success response."
	}
}
