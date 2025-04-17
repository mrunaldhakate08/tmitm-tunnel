package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"net/url"
	"time"
)

type AtlassianConfluenceSpace struct {
	List         []ConfluenceSpace `json:"list,omitempty"`
	ParentAccess bool              `json:"parent_access,omitempty"`
}
type ConfluenceSpace struct {
	Name   string `json:"name,omitempty"`
	Access bool   `json:"access,omitempty"`
}

var confluenceSpaceAccessHandlerTestCases = []struct {
	testInput 			ConfluenceSpaceAccessHandlerInputCaseStructure
	requestPath         string
	ConfluenceSpaceData AtlassianConfluenceSpace
	uuid                string
	rcuid               string
	testExpectedOutput  struct {
		Access bool
		Name   string
	}
	description string
}{
	{
		testInput: ConfluenceSpaceAccessHandlerInputCaseStructure{
			requestPath: "/wiki/Space1/SomePage",
			ConfluenceSpaceData: AtlassianConfluenceSpace{
				List: []ConfluenceSpace{
					{Name: "Space1", Access: true},
					{Name: "Space2", Access: false},
				},
				ParentAccess: false,
			},
			uuid:  "some-uuid",
			rcuid: "some-rcuid",
		},
		requestPath: "/wiki/Space1/SomePage",
		ConfluenceSpaceData: AtlassianConfluenceSpace{
			List: []ConfluenceSpace{
				{Name: "Space1", Access: true},
				{Name: "Space2", Access: false},
			},
			ParentAccess: false,
		},
		uuid:  "some-uuid",
		rcuid: "some-rcuid",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: true,
			Name:   "Space1",
		},
		description: "Test with request path containing Space1, should return access as true for Space1",
	},
	{
		testInput: ConfluenceSpaceAccessHandlerInputCaseStructure{
			requestPath: "/wiki/Space2/AnotherPage",
			ConfluenceSpaceData: AtlassianConfluenceSpace{
				List: []ConfluenceSpace{
					{Name: "Space1", Access: true},
					{Name: "Space2", Access: false},
				},
				ParentAccess: false,
			},
			uuid:  "some-uuid",
			rcuid: "some-rcuid",
		},
		requestPath: "/wiki/Space2/AnotherPage",
		ConfluenceSpaceData: AtlassianConfluenceSpace{
			List: []ConfluenceSpace{
				{Name: "Space1", Access: true},
				{Name: "Space2", Access: false},
			},
			ParentAccess: false,
		},
		uuid:  "some-uuid",
		rcuid: "some-rcuid",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: false,
			Name:   "Space2",
		},
		description: "Test with request path containing Space2, should return access as false for Space2",
	},
	{
		testInput: ConfluenceSpaceAccessHandlerInputCaseStructure{
			requestPath: "/wiki/SomeOtherSpace/AnotherPage",
			ConfluenceSpaceData: AtlassianConfluenceSpace{
				List: []ConfluenceSpace{
					{Name: "Space1", Access: true},
					{Name: "Space2", Access: false},
				},
				ParentAccess: true,
			},
			uuid:  "some-uuid",
			rcuid: "some-rcuid",
		},
		requestPath: "/wiki/SomeOtherSpace/AnotherPage",
		ConfluenceSpaceData: AtlassianConfluenceSpace{
			List: []ConfluenceSpace{
				{Name: "Space1", Access: true},
				{Name: "Space2", Access: false},
			},
			ParentAccess: true,
		},
		uuid:  "some-uuid",
		rcuid: "some-rcuid",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: true,
			Name:   "",
		},
		description: "Test with request path not matching any space, should return parent access (true)",
	},
	{
		testInput: ConfluenceSpaceAccessHandlerInputCaseStructure{
			requestPath: "/wiki/NoMatchHere",
			ConfluenceSpaceData: AtlassianConfluenceSpace{
				List: []ConfluenceSpace{
					{Name: "Space1", Access: true},
					{Name: "Space2", Access: false},
				},
				ParentAccess: false,
			},
			uuid:  "some-uuid",
			rcuid: "some-rcuid",
		},
		requestPath: "/wiki/NoMatchHere",
		ConfluenceSpaceData: AtlassianConfluenceSpace{
			List: []ConfluenceSpace{
				{Name: "Space1", Access: true},
				{Name: "Space2", Access: false},
			},
			ParentAccess: false,
		},
		uuid:  "some-uuid",
		rcuid: "some-rcuid",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: false,
			Name:   "",
		},
		description: "Test with request path not matching any space, should return parent access (false)",
	},
}

type AtlassianJiraProject struct {
	Boards       []JiraBoard `json:"boards,omitempty"`
	ParentAccess bool        `json:"parent_access,omitempty"`
}
type JiraBoard struct {
	Name   string `json:"name,omitempty"`
	Access bool   `json:"access,omitempty"`
}

var JiraBoardAccessHandlerTestCase = []struct {
	testInput 			JiraBoardAccessHandlerInputCaseStructure
	requestPath        string
	jiraProjData       AtlassianJiraProject
	uuid               string
	rcuid              string
	testExpectedOutput struct {
		Access bool
		Name   string
	}
	description string
}{
	{
		testInput: JiraBoardAccessHandlerInputCaseStructure{
			requestPath: "/jira/Board1/ViewIssues",
			jiraProjData: AtlassianJiraProject{
				Boards: []JiraBoard{
					{Name: "Board1", Access: true},
					{Name: "Board2", Access: false},
				},
				ParentAccess: false,
			},
			uuid:  "uuid-123",
			rcuid: "rcuid-456",
		},
		requestPath: "/jira/Board1/ViewIssues",
		jiraProjData: AtlassianJiraProject{
			Boards: []JiraBoard{
				{Name: "Board1", Access: true},
				{Name: "Board2", Access: false},
			},
			ParentAccess: false,
		},
		uuid:  "uuid-123",
		rcuid: "rcuid-456",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: true,
			Name:   "Board1",
		},
		description: "Test with request path containing Board1, should return access as true for Board1",
	},
	{
		testInput: JiraBoardAccessHandlerInputCaseStructure{
			requestPath: "/jira/Board2/ViewIssues",
			jiraProjData: AtlassianJiraProject{
				Boards: []JiraBoard{
					{Name: "Board1", Access: true},
					{Name: "Board2", Access: false},
				},
				ParentAccess: true,
			},
			uuid:  "uuid-789",
			rcuid: "rcuid-101",
		},
		requestPath: "/jira/Board2/ViewIssues",
		jiraProjData: AtlassianJiraProject{
			Boards: []JiraBoard{
				{Name: "Board1", Access: true},
				{Name: "Board2", Access: false},
			},
			ParentAccess: true,
		},
		uuid:  "uuid-789",
		rcuid: "rcuid-101",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: false,
			Name:   "Board2",
		},
		description: "Test with request path containing Board2, should return access as false for Board2",
	},
	{
		testInput: JiraBoardAccessHandlerInputCaseStructure{
			requestPath: "/jira/UnknownBoard/ViewIssues",
			jiraProjData: AtlassianJiraProject{
				Boards: []JiraBoard{
					{Name: "Board1", Access: true},
					{Name: "Board2", Access: false},
				},
				ParentAccess: true,
			},
			uuid:  "uuid-112",
			rcuid: "rcuid-113",
		},
		requestPath: "/jira/UnknownBoard/ViewIssues",
		jiraProjData: AtlassianJiraProject{
			Boards: []JiraBoard{
				{Name: "Board1", Access: true},
				{Name: "Board2", Access: false},
			},
			ParentAccess: true,
		},
		uuid:  "uuid-112",
		rcuid: "rcuid-113",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: true,
			Name:   "",
		},
		description: "Test with request path not matching any board, should return parent access (true)",
	},
	{
		testInput: JiraBoardAccessHandlerInputCaseStructure{
			requestPath: "/jira/NoMatchHere",
			jiraProjData: AtlassianJiraProject{
				Boards: []JiraBoard{
					{Name: "Board1", Access: true},
					{Name: "Board2", Access: false},
				},
				ParentAccess: false,
			},
			uuid:  "uuid-114",
			rcuid: "rcuid-115",
		},
		requestPath: "/jira/NoMatchHere",
		jiraProjData: AtlassianJiraProject{
			Boards: []JiraBoard{
				{Name: "Board1", Access: true},
				{Name: "Board2", Access: false},
			},
			ParentAccess: false,
		},
		uuid:  "uuid-114",
		rcuid: "rcuid-115",
		testExpectedOutput: struct {
			Access bool
			Name   string
		}{
			Access: false,
			Name:   "",
		},
		description: "Test with request path not matching any board, should return parent access (false)",
	},
}

var InjectionBytesTestCases = []struct {
	testInput 		   InjectionBytesInputCaseStructure
	policy             jwtOperations.RestrictionPolicy
	flow               proxy.Flow
	uuid, rcuid        string
	description        string
	testExpectedOutput []byte
}{
	{
		testInput: InjectionBytesInputCaseStructure{
			policy: jwtOperations.RestrictionPolicy{
				Type:          "clipboard",
				Config:        []string{"copy"},
				AccessControl: "Allow",
				Layer:         "Client",
			},
			flow: proxy.Flow{
				Request: &proxy.Request{
					Method: "GET",
					URL:    nil, 
				},
				Response: &proxy.Response{
					StatusCode: 200,
					CustomParameters: map[string]interface{}{},
				},
			},
			uuid:               "1234-5678-uuid",
			rcuid:              "abcd-efgh-rcuid",
		},
		policy: jwtOperations.RestrictionPolicy{
			Type:          "clipboard",
			Config:        []string{"copy"},
			AccessControl: "Allow",
			Layer:         "Client",
		},
		flow: proxy.Flow{
			Request: &proxy.Request{
				Method: "GET",
				URL:    nil, 
			},
			Response: &proxy.Response{
				StatusCode: 200,
				CustomParameters: map[string]interface{}{},
			},
		},
		uuid:               "1234-5678-uuid",
		rcuid:              "abcd-efgh-rcuid",
		description:        "Test 'copy' restriction policy, expecting the correct script tag for 'copy' functionality",
		testExpectedOutput: []byte(`<script src="https://local.miniorange.net/resources/js/mo-pu.js" nonce=""></script><script src="https://local.miniorange.net/resources/js/mo-cr.js" nonce=""></script><script nonce=""></script><script nonce="">if(!window.dpqz){}</script><body`),
	},
	// {
	// 	// Test Case 2: 'cut' restriction policy with custom flow
	// 	testInput: InjectionBytesInputCaseStructure{
	// 		policy: jwtOperations.RestrictionPolicy{
	// 			Type:          "clipboard",
	// 			Config:        []string{"cut"},
	// 			AccessControl: "Deny",
	// 			Layer:         "Client",
	// 		},
	// 		flow: proxy.Flow{
	// 			Request: &proxy.Request{
	// 				Method: "POST",
	// 				URL:    nil, 
	// 			},
	// 			Response: &proxy.Response{
	// 				StatusCode: 403,
	// 				CustomParameters: map[string]interface{}{},
	// 			},
	// 		},
	// 		uuid:               "abcd-1234-uuid",
	// 		rcuid:              "wxyz-5678-rcuid",
	// 	},
	// 	policy: jwtOperations.RestrictionPolicy{
	// 		Type:          "clipboard",
	// 		Config:        []string{"cut"},
	// 		AccessControl: "Deny",
	// 		Layer:         "Client",
	// 	},
	// 	flow: proxy.Flow{
	// 		Request: &proxy.Request{
	// 			Method: "POST",
	// 			URL:    nil, 
	// 		},
	// 		Response: &proxy.Response{
	// 			StatusCode: 403,
	// 			CustomParameters: map[string]interface{}{},
	// 		},
	// 	},
	// 	uuid:               "abcd-1234-uuid",
	// 	rcuid:              "wxyz-5678-rcuid",
	// 	description:        "Test 'cut' restriction policy, expecting the correct script tag for 'cut' functionality",
	// 	testExpectedOutput: []byte(`<script src="https://local.miniorange.net/resources/js/mo-pu.js" nonce=""></script><script src="https://local.miniorange.net/resources/js/mo-ctr.js" nonce=""></script><script nonce=""></script><script nonce="">if(!window.dvu){}</script><body`),
	// },
	// {
	// 	// Test Case 3: Empty 'paste' restriction policy
	// 	testInput: InjectionBytesInputCaseStructure{
	// 		policy: jwtOperations.RestrictionPolicy{
	// 			Type:          "clipboard",
	// 			Config:        []string{"paste"},
	// 			AccessControl: "Allow",
	// 			Layer:         "Client",
	// 		},
	// 		flow: proxy.Flow{
	// 			Request: &proxy.Request{
	// 				Method: "GET",
	// 				URL:    nil, 
	// 			},
	// 			Response: &proxy.Response{
	// 				StatusCode: 200,
	// 				CustomParameters: map[string]interface{}{},
	// 			},
	// 		},
	// 		uuid:               "abcd-1234-uuid",
	// 		rcuid:              "wxyz-5678-rcuid",
	// 	},
	// 	policy: jwtOperations.RestrictionPolicy{
	// 		Type:          "clipboard",
	// 		Config:        []string{"paste"},
	// 		AccessControl: "Allow",
	// 		Layer:         "Client",
	// 	},
	// 	flow: proxy.Flow{
	// 		Request: &proxy.Request{
	// 			Method: "GET",
	// 			URL:    nil, 
	// 		},
	// 		Response: &proxy.Response{
	// 			StatusCode: 200,
	// 			CustomParameters: map[string]interface{}{},
	// 		},
	// 	},
	// 	uuid:               "abcd-1234-uuid",
	// 	rcuid:              "wxyz-5678-rcuid",
	// 	description:        "Test 'paste' restriction policy, expecting the correct script tag for 'paste' functionality",
	// 	testExpectedOutput: []byte(`<script src="https://local.miniorange.net/resources/js/mo-pu.js" nonce=""></script><script src="https://local.miniorange.net/resources/js/mo-pr.js" nonce=""></script><script nonce=""></script><script nonce="">if(!window.qbtuf){}</script><body`),
	// },
	// {
	// 	// Test Case 4: 'context_menu' restriction policy
	// 	testInput: InjectionBytesInputCaseStructure{
	// 		policy: jwtOperations.RestrictionPolicy{
	// 			Type:          "clipboard",
	// 			Config:        []string{"context_menu"},
	// 			AccessControl: "Allow",
	// 			Layer:         "Client",
	// 		},
	// 		flow: proxy.Flow{
	// 			Request: &proxy.Request{
	// 				Method: "GET",
	// 				URL:    nil, 
	// 			},
	// 			Response: &proxy.Response{
	// 				StatusCode: 200,
	// 				CustomParameters: map[string]interface{}{},
	// 			},
	// 		},
	// 		uuid:               "context-1234-uuid",
	// 		rcuid:              "context-5678-rcuid",
	// 	},
	// 	policy: jwtOperations.RestrictionPolicy{
	// 		Type:          "clipboard",
	// 		Config:        []string{"context_menu"},
	// 		AccessControl: "Allow",
	// 		Layer:         "Client",
	// 	},
	// 	flow: proxy.Flow{
	// 		Request: &proxy.Request{
	// 			Method: "GET",
	// 			URL:    nil, 
	// 		},
	// 		Response: &proxy.Response{
	// 			StatusCode: 200,
	// 			CustomParameters: map[string]interface{}{},
	// 		},
	// 	},
	// 	uuid:               "context-1234-uuid",
	// 	rcuid:              "context-5678-rcuid",
	// 	description:        "Test 'context_menu' restriction policy, expecting the correct script tag for 'context_menu' functionality",
	// 	testExpectedOutput: []byte(`<script src="https://local.miniorange.net/resources/js/mo-pu.js" nonce=""></script><script src="https://local.miniorange.net/resources/js/mo-cmr.js" nonce=""></script><script nonce=""></script><script nonce="">if(!window.dpoufysnfov){}</script><body`),
	// },
	// {
	// 	// Test Case 5: 'text_selection' restriction policy
	// 	testInput: InjectionBytesInputCaseStructure{
	// 		policy: jwtOperations.RestrictionPolicy{
	// 			Type:          "clipboard",
	// 			Config:        []string{"text_selection"},
	// 			AccessControl: "Allow",
	// 			Layer:         "Client",
	// 		},
	// 		flow: proxy.Flow{
	// 			Request: &proxy.Request{
	// 				Method: "GET",
	// 				URL:    nil, 
	// 			},
	// 			Response: &proxy.Response{
	// 				StatusCode: 200,
	// 				CustomParameters: map[string]interface{}{},
	// 			},
	// 		},
	// 		uuid:               "abcd-1234-uuid",
	// 		rcuid:              "wxyz-5678-rcuid",
	// 	},
	// 	policy: jwtOperations.RestrictionPolicy{
	// 		Type:          "clipboard",
	// 		Config:        []string{"text_selection"},
	// 		AccessControl: "Allow",
	// 		Layer:         "Client",
	// 	},
	// 	flow: proxy.Flow{
	// 		Request: &proxy.Request{
	// 			Method: "GET",
	// 			URL:    nil, 
	// 		},
	// 		Response: &proxy.Response{
	// 			StatusCode: 200,
	// 			CustomParameters: map[string]interface{}{},
	// 		},
	// 	},
	// 	uuid:               "abcd-1234-uuid",
	// 	rcuid:              "wxyz-5678-rcuid",
	// 	description:        "Test 'text_selection' restriction policy, expecting the correct script tag for 'text_selection' functionality",
	// 	testExpectedOutput: []byte(`<script src="https://local.miniorange.net/resources/js/mo-pu.js" nonce=""></script><script src="https://local.miniorange.net/resources/js/mo-tsr.js" nonce=""></script><script nonce=""></script><script nonce="">if(!window.sfys){}</script><body`),
	// },
}

var EvaluateRestrictiontestCases = []struct {
	testInput 		EvaluateRestrictionInputCaseStructure
	ipAddress        string
	locations        []string
	accessControl    bool
	expectedOutput   bool
	expectedLocation string
	description      string
}{
	{
		testInput: EvaluateRestrictionInputCaseStructure{
			ipAddress:        "192.0.2.1",
			locations:        []string{"United States", "Canada"},
			accessControl:    true,
		},
		ipAddress:        "192.0.2.1",
		locations:        []string{"United States", "Canada"},
		accessControl:    true,
		expectedOutput:   true,
		expectedLocation: "United States",
		description:      "IP resolves to allowed country, access granted.",
	},
	{
		testInput: EvaluateRestrictionInputCaseStructure{
			ipAddress:        "203.0.113.3",
			locations:        []string{"France", "Germany"},
			accessControl:    true,
		},
		ipAddress:        "203.0.113.3",
		locations:        []string{"France", "Germany"},
		accessControl:    true,
		expectedOutput:   false,
		expectedLocation: "Japan",
		description:      "IP resolves to disallowed country, access denied.",
	},
	{
		testInput: EvaluateRestrictionInputCaseStructure{
			ipAddress:        "invalid-ip",
			locations:        []string{"France", "Germany"},
			accessControl:    true,
		},
		ipAddress:        "invalid-ip",
		locations:        []string{"France", "Germany"},
		accessControl:    true,
		expectedOutput:   false,
		expectedLocation: "ERROR_IN_LOCATION_RETRIEVAL",
		description:      "Invalid IP address, error in location retrieval.",
	},
	{
		testInput: EvaluateRestrictionInputCaseStructure{
			ipAddress:        "192.0.2.1",
			locations:        []string{"United States", "Canada"},
			accessControl:    true,
		},
		ipAddress:        "192.0.2.1",
		locations:        []string{"United States", "Canada"},
		accessControl:    true,
		expectedOutput:   true,
		expectedLocation: "United States",
		description:      "Location cached, access granted.",
	},
}

var TimeBasedRestrictionHandlerTestCases = []struct {
	testInput 		TimeBasedRestrictionInputCaseStructure
	startTime         string
	endTime           string
	timeZoneLocation  string
	accessControl     string
	uuid              string
	rcuid             string
	description       string
	expectedResult    bool
	expectedTimestamp string
}{
	{
		testInput: TimeBasedRestrictionInputCaseStructure{
			startTime:         "09:00",
			endTime:           "17:00",
			timeZoneLocation:  "UTC",
			accessControl:     "deny",
			uuid:              "test-uuid-2",
			rcuid:             "test-rcuid-2",
		},
		startTime:         "09:00",
		endTime:           "17:00",
		timeZoneLocation:  "UTC",
		accessControl:     "deny",
		uuid:              "test-uuid-2",
		rcuid:             "test-rcuid-2",
		description:       "Outside allowed time window with deny access",
		expectedResult:    true,
		expectedTimestamp: time.Now().In(time.UTC).Format("2006-01-02 15:04:05"),
	},
	{
		testInput: TimeBasedRestrictionInputCaseStructure{
			startTime:         "00:00",
			endTime:           "00:00",
			timeZoneLocation:  "UTC",
			accessControl:     "deny",
			uuid:              "test-uuid-5",
			rcuid:             "test-rcuid-5",
		},
		startTime:         "00:00",
		endTime:           "00:00",
		timeZoneLocation:  "UTC",
		accessControl:     "deny",
		uuid:              "test-uuid-5",
		rcuid:             "test-rcuid-5",
		description:       "Start and end time same (00:00) with deny",
		expectedResult:    true,
		expectedTimestamp: time.Now().In(time.UTC).Format("2006-01-02 15:04:05"),
	},
	{
		testInput: TimeBasedRestrictionInputCaseStructure{
			startTime:         "09:00",
			endTime:           "05:00",
			timeZoneLocation:  "UTC",
			accessControl:     "deny",
			uuid:              "test-uuid-6",
			rcuid:             "test-rcuid-6",
		},
		startTime:         "09:00",
		endTime:           "05:00",
		timeZoneLocation:  "UTC",
		accessControl:     "deny",
		uuid:              "test-uuid-6",
		rcuid:             "test-rcuid-6",
		description:       "Start time greater than end time (deny access)",
		expectedResult:    true,
		expectedTimestamp: time.Now().In(time.UTC).Format("2006-01-02 15:04:05"),
	},
	{
		testInput: TimeBasedRestrictionInputCaseStructure{
			startTime:         "11:00",
			endTime:           "13:00",
			timeZoneLocation:  "UTC",
			accessControl:     "allow",
			uuid:              "test-uuid-8",
			rcuid:             "test-rcuid-8",
		},
		startTime:         "11:00",
		endTime:           "13:00",
		timeZoneLocation:  "UTC",
		accessControl:     "allow",
		uuid:              "test-uuid-8",
		rcuid:             "test-rcuid-8",
		description:       "Current time outside range with allow access",
		expectedResult:    false,
		expectedTimestamp: time.Now().In(time.UTC).Format("2006-01-02 15:04:05"),
	},
}

var PreventAccessFileTestCases = []struct {
	testInput 			PreventAccessFileInputCaseStructure
	flow               *proxy.Flow
	networkCycle       string
	casbApp            string
	testExpectedOutput bool
	description        string
}{
	{
		testInput: PreventAccessFileInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL:    &url.URL{Host: "api.media.atlassian.com", Path: "/binary", RawQuery: "dl=true"},
					Method: "GET",
				},
			},
			networkCycle:       "request",
			casbApp:            "atlassian",
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL:    &url.URL{Host: "api.media.atlassian.com", Path: "/binary", RawQuery: "dl=true"},
				Method: "GET",
			},
		},
		networkCycle:       "request",
		casbApp:            "atlassian",
		testExpectedOutput: false, // Should block based on Atlassian condition
		description:        "Atlassian export request with binary file",
	},
	{
		testInput: PreventAccessFileInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL:    &url.URL{Host: "www.google.com", Path: "/sharing/boq/driveshare"},
					Method: "GET",
				},
			},
			networkCycle:       "request",
			casbApp:            "google",
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL:    &url.URL{Host: "www.google.com", Path: "/sharing/boq/driveshare"},
				Method: "GET",
			},
		},
		networkCycle:       "request",
		casbApp:            "google",
		testExpectedOutput: false,
		description:        "Google Drive sharing file URL",
	},
	{
		testInput: PreventAccessFileInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL:    &url.URL{Host: "www.google.com", Path: "/sharing/boq/driveshare"},
					Method: "GET",
				},
			},
			networkCycle:       "request",
			casbApp:            "google",
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL:    &url.URL{Host: "officeapps.live.com", Path: "/download.aspx"},
				Method: "GET",
			},
		},
		networkCycle:       "request",
		casbApp:            "office365",
		testExpectedOutput: false,
		description:        "Office 365 download request",
	},
	{
		testInput: PreventAccessFileInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL:    &url.URL{Host: "www.google.com", Path: "/sharing/boq/driveshare"},
					Method: "GET",
				},
			},
			networkCycle:       "request",
			casbApp:            "google",
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL:    &url.URL{Host: "mail-attachment.googleusercontent.com", Path: "/download", RawQuery: "format=pdf"},
				Method: "GET",
			},
		},
		networkCycle:       "request",
		casbApp:            "google",
		testExpectedOutput: false,
		description:        "Google attachment file download",
	},
	{
		testInput: PreventAccessFileInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL:    &url.URL{Host: "example.com", Path: "/document"},
					Method: "GET",
				},
			},
			networkCycle:       "request",
			casbApp:            "unknown", 
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL:    &url.URL{Host: "example.com", Path: "/document"},
				Method: "GET",
			},
		},
		networkCycle:       "request",
		casbApp:            "unknown",
		testExpectedOutput: true,
		description:        "Request from unknown application",
	},
}

var Office365CustomFeatureTestCases = []struct {
	testInput          Office365CustomFeatureInputCaseStructure
	flow               *proxy.Flow
	testExpectedOutput bool
	description        string
}{
	{
		testInput: Office365CustomFeatureInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Host: "officeapps.live.com",
						Path: "pptsharepointsaveashandler",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "officeapps.live.com",
					Path: "pptsharepointsaveashandler",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should restrict copy operations on PowerPoint SharePoint save as handler",
	},
	{
		testInput: Office365CustomFeatureInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Host: "officeapps.live.com",
						Path: "randompath",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "officeapps.live.com",
					Path: "randompath",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should allow operations on other paths",
	},
	{
		testInput: Office365CustomFeatureInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Host: "example.com",
						Path: "pptsharepointsaveashandler",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Host: "example.com",
					Path: "pptsharepointsaveashandler",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should allow operations on non-OneDrive hosts",
	},
}

var OnedriveFileDeleteRestrictionTestCases = []struct {
	testInput			OnedriveFileDeleteRestrictionInputCaseStructure
	flow               *proxy.Flow
	testExpectedOutput bool
	description        string
}{
	{
		testInput: OnedriveFileDeleteRestrictionInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Path: "me/drive/items",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "me/drive/items",
				},
			},
		},
		testExpectedOutput: false,
		description:        "Should restrict deletion of items in OneDrive",
	},
	{
		testInput: OnedriveFileDeleteRestrictionInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Path: "me/randompath",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "me/randompath",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should allow operations on other paths",
	},
}

var SharepointFileCopyRestrictionTestCases = []struct {
	testInput 		    SharepointFileCopyRestrictionInputCaseStructure
	flow               *proxy.Flow
	testExpectedOutput bool
	description        string
}{
	{
		testInput: SharepointFileCopyRestrictionInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Path: "CreateCopyJobs",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "CreateCopyJobs",
				},
			},
		},
		testExpectedOutput: false,
		description:        "Should restrict file copy operations using CreateCopyJobs",
	},
	{
		testInput: SharepointFileCopyRestrictionInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Path: "/subfolder/hostuploadhandler.ashx",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "/subfolder/hostuploadhandler.ashx",
				},
			},
		},
		testExpectedOutput: false,
		description:        "Should restrict operations using hostuploadhandler.ashx",
	},
	{
		testInput: SharepointFileCopyRestrictionInputCaseStructure{
			flow: &proxy.Flow{
				Request: &proxy.Request{
					URL: &url.URL{
						Path: "randompath",
					},
				},
			},
		},
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "randompath",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should allow operations on unrelated paths",
	},
}

var SharepointFileDeleteRestrictionTestCases = []struct {
	flow               *proxy.Flow
	testExpectedOutput bool
	description        string
}{
	{
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "_api/$batch",
				},
				Body: []byte("recycle"),
			},
		},
		testExpectedOutput: false,
		description:        "Should restrict delete operations using _api/$batch with recycle in body",
	},
	{
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "_api/random",
				},
			},
		},
		testExpectedOutput: true,
		description:        "Should allow operations on unrelated API paths",
	},
	{
		flow: &proxy.Flow{
			Request: &proxy.Request{
				URL: &url.URL{
					Path: "_api/me/drives/123/items",
				},
			},
		},
		testExpectedOutput: false,
		description:        "Should restrict delete operations matching drive item patterns",
	},
}

var IpRestrictionHandlerTestCases = []struct {
	testInput          IpRestrictionInputCaseStructure
	ipList             []string
	restrictIP         bool
	ip                 string
	uuid               string
	rcuid              string
	description        string
	testExpectedOutput bool
}{
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{"192.168.1.1", "10.0.0.1"},
			restrictIP: true,
			ip:         "192.168.1.1",
			uuid:       "123-abc",
			rcuid:      "456-def",
		},
		ipList:             []string{"192.168.1.1", "10.0.0.1"},
		restrictIP:         true,
		ip:                 "192.168.1.1",
		uuid:               "123-abc",
		rcuid:              "456-def",
		description:        "Should allow the IP when it is in the restricted IP list and restriction is enabled",
		testExpectedOutput: true,
	},
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{"192.168.1.1", "10.0.0.1"},
			restrictIP: true,
			ip:         "192.168.2.2",
			uuid:       "789-ghi",
			rcuid:      "012-jkl",
		},
		ipList:             []string{"192.168.1.1", "10.0.0.1"},
		restrictIP:         true,
		ip:                 "192.168.2.2",
		uuid:               "789-ghi",
		rcuid:              "012-jkl",
		description:        "Should deny the IP when it is not in the restricted IP list and restriction is enabled",
		testExpectedOutput: false,
	},
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{"192.168.1.1", "10.0.0.1"},
			restrictIP: false,
			ip:         "192.168.1.1",
			uuid:       "123-mno",
			rcuid:      "456-pqr",
		},
		ipList:             []string{"192.168.1.1", "10.0.0.1"},
		restrictIP:         false,
		ip:                 "192.168.1.1",
		uuid:               "123-mno",
		rcuid:              "456-pqr",
		description:        "Should deny the IP when it is in the unrestricted IP list and restriction is disabled",
		testExpectedOutput: false,
	},
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{"192.168.1.1", "10.0.0.1"},
			restrictIP: false,
			ip:         "192.168.2.2",
			uuid:       "789-stu",
			rcuid:      "012-vwx",
		},
		ipList:             []string{"192.168.1.1", "10.0.0.1"},
		restrictIP:         false,
		ip:                 "192.168.2.2",
		uuid:               "789-stu",
		rcuid:              "012-vwx",
		description:        "Should allow the IP when it is not in the unrestricted IP list and restriction is disabled",
		testExpectedOutput: true,
	},
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{},
			restrictIP: true,
			ip:         "10.0.0.1",
			uuid:       "abc-123",
			rcuid:      "def-456",
		},
		ipList:             []string{},
		restrictIP:         true,
		ip:                 "10.0.0.1",
		uuid:               "abc-123",
		rcuid:              "def-456",
		description:        "Should deny the IP when the restricted IP list is empty and restriction is enabled",
		testExpectedOutput: false,
	},
	{
		testInput: IpRestrictionInputCaseStructure{
			ipList:     []string{},
			restrictIP: false,
			ip:         "10.0.0.1",
			uuid:       "ghi-789",
			rcuid:      "jkl-012",
		},
		ipList:             []string{},
		restrictIP:         false,
		ip:                 "10.0.0.1",
		uuid:               "ghi-789",
		rcuid:              "jkl-012",
		description:        "Should allow the IP when the unrestricted IP list is empty and restriction is disabled",
		testExpectedOutput: true,
	},
}

var DownloadFileTypeRestrictionHandlerTestCases = []struct {
	testInput                FileTypeInputCaseStructure
	fileType                 []string
	accessControl            string
	contentDispositionHeader string
	uuid                     string
	rcuid                    string
	description              string
	expectedResult           bool
	expectedFileType         string
}{
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{"pdf", "jpg"},
			accessControl:            "allow",
			contentDispositionHeader: "attachment; filename=test.pdf",
			uuid:                     "123-abc",
			rcuid:                    "456-def",
		},
		fileType:                 []string{"pdf", "jpg"},
		accessControl:            "allow",
		contentDispositionHeader: "attachment; filename=test.pdf",
		uuid:                     "123-abc",
		rcuid:                    "456-def",
		description:              "Should allow download when file type is in the allowed list",
		expectedResult:           true,
		expectedFileType:         "pdf",
	},
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{"exe", "bat"},
			accessControl:            "deny",
			contentDispositionHeader: "attachment; filename=malware.exe",
			uuid:                     "789-ghi",
			rcuid:                    "012-jkl",
		},
		fileType:                 []string{"exe", "bat"},
		accessControl:            "deny",
		contentDispositionHeader: "attachment; filename=malware.exe",
		uuid:                     "789-ghi",
		rcuid:                    "012-jkl",
		description:              "Should deny download when file type is in the denied list",
		expectedResult:           false,
		expectedFileType:         "exe",
	},
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{"zip", "tar"},
			accessControl:            "allow",
			contentDispositionHeader: "attachment; filename=archive.zip",
			uuid:                     "123-mno",
			rcuid:                    "456-pqr",
		},
		fileType:                 []string{"zip", "tar"},
		accessControl:            "allow",
		contentDispositionHeader: "attachment; filename=archive.zip",
		uuid:                     "123-mno",
		rcuid:                    "456-pqr",
		description:              "Should allow download when file type matches the allowed list",
		expectedResult:           true,
		expectedFileType:         "zip",
	},
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{"mp4", "mkv"},
			accessControl:            "deny",
			contentDispositionHeader: "attachment; filename=video.avi",
			uuid:                     "789-stu",
			rcuid:                    "012-vwx",
		},
		fileType:                 []string{"mp4", "mkv"},
		accessControl:            "deny",
		contentDispositionHeader: "attachment; filename=video.avi",
		uuid:                     "789-stu",
		rcuid:                    "012-vwx",
		description:              "Should allow download when file type is not in the denied list",
		expectedResult:           true,
		expectedFileType:         "",
	},
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{},
			accessControl:            "allow",
			contentDispositionHeader: "attachment; filename=anyfile.txt",
			uuid:                     "abc-123",
			rcuid:                    "def-456",
		},
		fileType:                 []string{},
		accessControl:            "allow",
		contentDispositionHeader: "attachment; filename=anyfile.txt",
		uuid:                     "abc-123",
		rcuid:                    "def-456",
		description:              "Should deny download when no file types are specified in the allowed list",
		expectedResult:           false,
		expectedFileType:         "",
	},
	{
		testInput: FileTypeInputCaseStructure{
			fileType:                 []string{},
			accessControl:            "deny",
			contentDispositionHeader: "attachment; filename=anyfile.txt",
			uuid:                     "ghi-789",
			rcuid:                    "jkl-012",
		},
		fileType:                 []string{},
		accessControl:            "deny",
		contentDispositionHeader: "attachment; filename=anyfile.txt",
		uuid:                     "ghi-789",
		rcuid:                    "jkl-012",
		description:              "Should allow download when no file types are specified in the denied list",
		expectedResult:           true,
		expectedFileType:         "",
	},
}
