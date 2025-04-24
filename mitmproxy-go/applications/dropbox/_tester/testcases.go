package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"net/url"
)

var testCases = map[string][]TestCasesStructure{
	"BaseControllerDropbox":      {},
	"SamlRequestModifierDropbox": {},
	"ResponseCASBHandler":        {},
	"ApplicationSelector": {
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							Header: http.Header{},
							URL: &url.URL{
								Scheme: "https",
								Host:   "www.dropbox.com",
								Path:   "/home",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "dropbox",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for basic dropbox application domain",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "api.dropboxapi.com",
								Path: "/2/reel/get_temporary_video_download_link",
							},
							Header: http.Header{
								"Origin": []string{"https://replay.dropbox.com"},
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "replay",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for api.dropboxapi.com with Origin header",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "www.dropbox.com",
								Path: "/paper/ep/onboarding?productType=1&role=work",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "paper",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for path-based application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "dash.dropbox.com",
								Path: "/",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "dash",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for dash application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "replay.dropbox.com",
								Path: "/html/user_survey.html",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "replay",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for replay application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "www.dropbox.com",
								Path: "/signatures",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "signatures",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for signature application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "docsend.com",
								Path: "/documents/35971663/download",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "docsend",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for docsend application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "www.dropbox.com",
								Path: "backup/all?_tk=web_left_nav_bar",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "backup",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for backup application selection",
		},
		{
			testInput: InputCaseStructure{
				applicationSelectorInput: ApplicationSelectorDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							URL: &url.URL{
								Host: "www.dropbox.com",
								Path: "/transfer/manage?referrer=waffle",
							},
						},
					},
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				applicationSelectorExpected: ApplicationSelectorDropbox{
					appName: "transfer",
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				applicationSelectorReceived: ApplicationSelectorDropbox{
					appName: "",
				},
			},
			description: "Test case for transfer application selection",
		},
	},
}
