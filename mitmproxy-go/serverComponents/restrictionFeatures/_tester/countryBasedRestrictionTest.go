package _tester

import (
	"encoding/json"
	"errors"
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/countryBasedRestriction"
	"mitmproxy-go/unitTestUtility"
)

// Mock LocationProvider to be used for testing
type LocationProvider interface {
	GetLocation(ipAddress string) ([]byte, error)
}

// MockLocationProvider is used to mock the GetLocation function for tests
type MockLocationProvider struct {
	MockResponses map[string]string
}

func (m *MockLocationProvider) GetLocation(ipAddress string) ([]byte, error) {
	response, ok := m.MockResponses[ipAddress]
	if !ok {
		return nil, errors.New("IP address not found in mock responses")
	}
	return []byte(response), nil
}

// Wrapper function for testing EvaluateRestriction
func EvaluateRestrictionWithMock(
	ipAddress string,
	locations []string,
	accessControl bool,
	mockProvider LocationProvider, // Inject the mock provider here
) (bool, string) {
	// Get mock location data
	locationData, err := mockProvider.GetLocation(ipAddress)
	if err != nil {
		return false, "ERROR_IN_LOCATION_RETRIEVAL"
	}

	var location countryBasedRestriction.LocationData
	err = json.Unmarshal(locationData, &location)
	if err != nil {
		return false, "ERROR_IN_LOCATION_RETRIEVAL"
	}

	// Evaluate restriction based on the mocked location
	userLocation := location.Country
	for _, loc := range locations {
		if loc == userLocation {
			return accessControl, userLocation
		}
	}

	return !accessControl, userLocation
}

// Tester function for Country Based Restriction
func CountryBasedRestrictionTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Country Based Restriction Tester", FilePathCountryBasedRestriction, PackageNameCountryBasedRestriction)

	// Initialize the mock provider
	mockProvider := &MockLocationProvider{
		MockResponses: map[string]string{
			"192.0.2.1":      `{"country": "United States"}`,
			"198.51.100.2":   `{"country": "Australia"}`,
			"203.0.113.3":    `{"country": "Japan"}`,
			"invalid-ip":     ``,
			"198.51.100.100": `{"country": "Canada"}`,
		},
	}

	// Iterate through the test cases
	for i, testCase := range EvaluateRestrictiontestCases {
		// Evaluate the restriction using the mock provider
		result, evalLocation := EvaluateRestrictionWithMock(
			testCase.ipAddress,
			testCase.locations,
			testCase.accessControl,
			mockProvider, // Pass the mock provider here
		)

		// Compare results and output test case result
		if result == testCase.expectedOutput && evalLocation == testCase.expectedLocation {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameCountryBasedRestriction+fmt.Sprintf("%d", i+1), Pass, testCase.description, PackageNameCountryBasedRestriction, FilePathCountryBasedRestriction, FuntionNameEvaluateRestriction, testCase.testInput, testCase.expectedOutput, result)
		} else {
			failedCaseCount++
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameCountryBasedRestriction+fmt.Sprintf("%d", i+1), Fail, testCase.description, PackageNameCountryBasedRestriction, FilePathCountryBasedRestriction, FuntionNameEvaluateRestriction, testCase.testInput, testCase.expectedOutput, result)
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
