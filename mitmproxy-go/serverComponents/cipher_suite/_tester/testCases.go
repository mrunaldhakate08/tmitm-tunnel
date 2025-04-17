package _tester

var DecryptAESTestCases = []testCasesStructure{
	// Test Case - 1  All the values are correct
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		encrypted:   "15e8bf4e3312cc46f8471609a1657ad1",
		iv:          []byte("wKaCrTvPbwc8owyI"),
		description: "Test case for Decrypting user passwords with valid inputs",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "15e8bf4e3312cc46f8471609a1657ad1",
			InputIv:        []byte("wKaCrTvPbwc8owyI"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "Avdhesh@1234",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	// Test Case - 2  Invalid key length
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgR"),
		encrypted:   "15e8bf4e3312cc46f8471609a1657ad1",
		iv:          []byte("wKaCrTvPbwc8owyI"),
		description: "Test case for Decrypting user passwords with invalid key length",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgR"),
			InputPlaintext: "15e8bf4e3312cc46f8471609a1657ad1",
			InputIv:        []byte("wKaCrTvPbwc8owyI"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "",
			ResultErrorExpected:     "crypto/aes: invalid key size 29",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	// Test Case - 3  Odd-length encrypted string
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		encrypted:   "15e8bf4e3312cc46f8471609a",
		iv:          []byte("wKaCrTvPbwc8owyI"),
		description: "Test case for Decrypting user passwords with odd-length encrypted string",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "15e8bf4e3312cc46f8471609a",
			InputIv:        []byte("wKaCrTvPbwc8owyI"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "",
			ResultErrorExpected:     "encoding/hex: odd length hex string",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
}

var DecryptXORTestCases = []struct {
	encryptedData      string
	encryptionKey	   string
	description        string
	testInput 		   DecryptXORInputCaseStructure
	testExpectedOutput struct {
		ResultPlaintextExpected string
		ResultErrorExpected     string
	}
	testReceivedOutput struct {
		ResultPlaintextReceived string
		ResultErrorReceived     string
	}
}{
	{
		encryptedData: "JxknUUkDIykDIhJPMAo7IA==",
		encryptionKey: "tvJ4ipFJqGfoDoCT",
		description:   "Valid Base64 encoded input",
		testInput: DecryptXORInputCaseStructure{
			encryptedData: "JxknUUkDIykDIhJPMAo7IA==",
			encryptionKey: "tvJ4ipFJqGfoDoCT",
		},
		testExpectedOutput: struct {
			ResultPlaintextExpected string
			ResultErrorExpected     string
		}{
			ResultPlaintextExpected: "Some secret text",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: struct {
			ResultPlaintextReceived string
			ResultErrorReceived     string
		}{},
	},
	{
		encryptedData: "InvalidBase64String", // Invalid Base64
		encryptionKey: "tvJ4ipFJqGfoDoCT",
		description:   "Invalid Base64 input",
		testInput: DecryptXORInputCaseStructure{
			encryptedData: "InvalidBase64String",
			encryptionKey: "tvJ4ipFJqGfoDoCT",
		},
		testExpectedOutput: struct {
			ResultPlaintextExpected string
			ResultErrorExpected     string
		}{
			ResultPlaintextExpected: "InvalidBase64String",
			ResultErrorExpected:     "illegal base64 data at input byte 16",
		},
		testReceivedOutput: struct {
			ResultPlaintextReceived string
			ResultErrorReceived     string
		}{},
	},
	{
		encryptedData: "", // Empty input
		encryptionKey: "tvJ4ipFJqGfoDoCT",
		description:   "Empty input",
		testInput: DecryptXORInputCaseStructure{
			encryptedData: "",
			encryptionKey: "tvJ4ipFJqGfoDoCT",
		},
		testExpectedOutput: struct {
			ResultPlaintextExpected string
			ResultErrorExpected     string
		}{
			ResultPlaintextExpected: "", // Should return empty string
			ResultErrorExpected:     "", // No error expected
		},
		testReceivedOutput: struct {
			ResultPlaintextReceived string
			ResultErrorReceived     string
		}{},
	},
}

var EncryptAESTestCases = []testCasesStructure{
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRh"),
		plaintext:   "sampleText",
		iv:          []byte("WnsbVfXI6f5MYVGy"),
		description: "Test case for encrypting user passwords with invalid key length in the passwordEncryptionApiSSO",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRh"),
			InputPlaintext: "sampleText",
			InputIv:        []byte("WnsbVfXI6f5MYVGy"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "",
			ResultErrorExpected:     "crypto/aes: invalid key size 30",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		plaintext:   "",
		iv:          []byte("WnsbVfXI6f5MYVGy"),
		description: "Test case for encrypting user passwords with empty plain text in the passwordEncryptionApiSSO",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "",
			InputIv:        []byte("WnsbVfXI6f5MYVGy"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "8485fc8cb4c59be45d1ed505db9b9ced",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		plaintext:   "1234567890123456",
		iv:          []byte("WnsbVfXI6f5MYVGy"),
		description: "Test case for encrypting user passwords with plain text is a mutiple of block size in the passwordEncryptionApiSSO",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "1234567890123456",
			InputIv:        []byte("WnsbVfXI6f5MYVGy"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "7945f24181b59c2252e806edcb854985755e4e09f5cef5e6f98cfcc985e1ef0b",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		plaintext:   "short",
		iv:          []byte("WnsbVfXI6f5MYVGy"),
		description: "Test case for encrypting user passwords with input plain text is less than block in the passwordEncryptionApiSSO",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "short",
			InputIv:        []byte("WnsbVfXI6f5MYVGy"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "a78a350b6299489801ac275fb79f47f0",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
	{
		key:         []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
		plaintext:   "This input is definitely longer than the block size",
		iv:          []byte("WnsbVfXI6f5MYVGy"),
		description: "Test case for encrypting user passwords with  plain text exceeds block size in the passwordEncryptionApiSSO",
		testInput: InputCaseStructure{
			InputKey:       []byte("gq6hfu6ktf6g8nrB5qOxjt4L9QNgRhtW"),
			InputPlaintext: "This input is definitely longer than the block size",
			InputIv:        []byte("WnsbVfXI6f5MYVGy"),
		},
		testExpectedOutput: TestResultExpectedStructure{
			ResultPlaintextExpected: "d4430a097ea0b4a384a9475444d6fa50b33cbe4afbcfb6c64e7a545493fcc136a67c9b219a1b50070788cd6e2e3496e5b9d36283c3e432047cbac308ee557bdf",
			ResultErrorExpected:     "",
		},
		testReceivedOutput: TestResultReceivedStructure{
			ResultPlaintextReceived: "",
			ResultErrorReceived:     "",
		},
	},
}

var EncryptXORTestCases = []struct {
	description    string
	data           string
	encryptionkey  string
	expectedOutput string
}{
	{
		description:    "Encrypt a simple string",
		data:           "HelloWorld",
		encryptionkey:  "tvJ4ipFJqGfoDoCT",
		expectedOutput: "PBMmWAYnKTgdIw==",
	},
	{
		description:    "Encrypt an empty string",
		data:           "",
		encryptionkey:  "tvJ4ipFJqGfoDoCT",
		expectedOutput: "",
	},
	{
		description:    "Encrypt a string with special characters",
		data:           "!@#$%^&*()",
		encryptionkey:  "tvJ4ipFJqGfoDoCT",
		expectedOutput: "VTZpEEwuYGBZbg==",
	},
	{
		description:    "Encrypt a longer string",
		data:           "This is a test string for XOR encryption.",
		encryptionkey:  "tvJ4ipFJqGfoDoCT",
		expectedOutput: "IB4jR0kZNWoQZxIKNxtjJwAEI1oOUCAlA2c+IBZPJjoXBDNEHRkpJF8=",
	},
	{
		description:    "Encrypt a string containing spaces",
		data:           "spaces are here",
		encryptionkey:  "tvJ4ipFJqGfoDoCT",
		expectedOutput: "BwYrVwwDZisDIkYHIR0m",
	},
}

var SplitSamlXmlIntoPartsTestCases = []struct {
	description   string
	xmlString     string
	partLength    int
	uuid          string
	rcuid         string
	testInput     SplitSamlXmlIntoPartsInputCaseStructure
	expectedParts []string
	expectedError string
}{
	{
		description:   "Normal case with part length of 5",
		xmlString:     "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghij",
		partLength:    5,
		uuid:          "uuid1",
		rcuid:         "rcuid1",
		testInput: SplitSamlXmlIntoPartsInputCaseStructure{
			xmlString:     "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghij",
			partLength:    5,
			uuid:          "uuid1",
			rcuid:         "rcuid1",
		},
		expectedParts: []string{"abcde", "fghij", "abcde", "fghij", "abcde", "fghij", "abcde", "fghij", "abcde", "fghij"},
		expectedError: "",
	},
	{
		description:   "Edge case with exact length for parts",
		xmlString:     "abcdefghij", // 10 characters
		partLength:    2,
		uuid:          "uuid2",
		rcuid:         "rcuid2",
		testInput: SplitSamlXmlIntoPartsInputCaseStructure{
			xmlString:     "abcdefghij", // 10 characters
			partLength:    2,
			uuid:          "uuid2",
			rcuid:         "rcuid2",
		},
		expectedParts: []string{},
		expectedError: "XML string too short to be split into 9 parts of length 2",
	},
	{
		description:   "Error case: XML string too short",
		xmlString:     "short", // 5 characters
		partLength:    10,
		uuid:          "uuid3",
		rcuid:         "rcuid3",
		testInput: SplitSamlXmlIntoPartsInputCaseStructure{
			xmlString:     "short", // 5 characters
			partLength:    10,
			uuid:          "uuid3",
			rcuid:         "rcuid3",
		},
		expectedParts: nil,
		expectedError: "XML string too short to be split into 9 parts of length 10",
	},
	{
		description:   "Normal case with no UUID and RCUID",
		xmlString:     "abcdefghijabcdefghijabcdefghij",
		partLength:    3,
		uuid:          "",
		rcuid:         "",
		testInput: SplitSamlXmlIntoPartsInputCaseStructure{
			xmlString:     "abcdefghijabcdefghijabcdefghij",
			partLength:    3,
			uuid:          "",
			rcuid:         "",
		},
		expectedParts: []string{"abc", "def", "ghi", "jab", "cde", "fgh", "ija", "bcd", "efg", "hij"},
		expectedError: "",
	},
}

var ShiftSamlResponsePartsForwardTestCases = []struct {
	description string
	elements    []string
	shiftAmount int
	testInput   ShiftSamlResponsePartsForwardInputCaseStructure
	expected    []string
	expectError string
}{
	{
		description: "Valid Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 2,
		testInput: ShiftSamlResponsePartsForwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 2,
		},
		expected:    []string{"h", "i", "a", "b", "c", "d", "e", "f", "g", "j"},
		expectError: "",
	},
	{
		description: "Zero Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 0,
		testInput: ShiftSamlResponsePartsForwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 2,
		},
		expected:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}, // No change expected
		expectError: "",
	},
	{
		description: "Exceeding Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 11,   
		testInput: ShiftSamlResponsePartsForwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 11,
		},                                                      // 11 % 10 = 1
		expected:    []string{"h", "i", "a", "b", "c", "d", "e", "f", "g", "j"}, // Expected output after shifting
		expectError: "",
	},
	{
		description: "Invalid Length",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, // Only 9 elements
		shiftAmount: 1,
		testInput: ShiftSamlResponsePartsForwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, // Only 9 elements
			shiftAmount: 1,
		},
		expected:    nil,
		expectError: "array must contain exactly 10 elements", // Expected error message
	},
}

var ShiftSamlResponsePartsBackwardTestCases = []struct {
	description string
	elements    []string
	shiftAmount int
	testInput   ShiftSamlResponsePartsBackwardInputCaseStructure
	expected    []string
	expectError string
}{
	{
		description: "Valid Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 2,
		testInput: ShiftSamlResponsePartsBackwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 2,
		},
		expected:    []string{"c", "d", "e", "f", "g", "h", "i", "a", "b", "j"}, // Expected output after shifting backward
		expectError: "",
	},
	{
		description: "Zero Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 0,
		testInput: ShiftSamlResponsePartsBackwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 0,
		},
		expected:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}, // No change expected
		expectError: "",
	},
	{
		description: "Negative Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: -1,
		testInput: ShiftSamlResponsePartsBackwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: -1,
		},
		expected:    []string{"i", "a", "b", "c", "d", "e", "f", "g", "h", "j"}, // Expected output after shifting backward
		expectError: "",
	},
	{
		description: "Exceeding Shift",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		shiftAmount: 11,     
		testInput: ShiftSamlResponsePartsBackwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			shiftAmount: 11,  
		},                                                    // 11 % 9 = 2
		expected:    []string{"c", "d", "e", "f", "g", "h", "i", "a", "b", "j"}, // Expected output after shifting backward
		expectError: "",
	},
	{
		description: "Invalid Length",
		elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, // Only 9 elements
		shiftAmount: 1,
		testInput: ShiftSamlResponsePartsBackwardInputCaseStructure{
			elements:    []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, // Only 9 elements
			shiftAmount: 1,
		},
		expected:    nil,
		expectError: "array must contain exactly 10 elements", // Expected error message
	},
}
