package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"net/url"
)

var testCases = map[string][]TestCasesStructure{
	"SamlRequestModifierDropbox": {
		{
			testInput: InputCaseStructure{
				samlRequestModifierInput: SamlRequestModifierDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							Header: http.Header{
								"Cookie": []string{`gvc=MTMxNDIyNTQ0MDUxNDU3NTQ5NDQ5MDMzMjY0NDQ1MTY2MDU4NTA%3D; t=54M4P18Hke0IUGJ6jyV5aqjd; __Host-js_csrf=54M4P18Hke0IUGJ6jyV5aqjd; locale=en; __Host-logged-out-session=ChCdpoVUZ7DH5GX3HNdZh4QBENL5ucAGGi5BTTRFM0JFbjJoTDBHak9fMUhOY2FpMjVXZGxqT0lwR3RnZHhZVVJ2aklOMDVR; dbx_js_analytics_id=AADe1H8zllpDPHKnfINTZEmyWpAWMu0uNWpZkC4zUp5hCA; MOPROXYTOKEN-DROPBOX=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJvcmdhbml6YXRpb24iOiJiYWNvdC5pbiIsImVtYWlsIjoicnVzaGlrZXNoQGJhY290LmluIiwiYXBwLWlkIjoiNjdmZjg3OTliNzRiYTY5Mjc2ZmRiYWZhIiwiYXBwbGljYXRpb24tdHlwZSI6eyJuYW1lIjoiZHJvcGJveCJ9LCJjYXNiLWFwcGxpY2F0aW9uIjoiZHJvcGJveCIsImdyb3VwLWlkIjoiNjdmZjg3YWViNzRiYTY5Mjc2ZmRiYjA3IiwidGVuYW50LWlkIjoiNjdmZjc3ZmU3YzdlZWMzZDViMGYyNmJiIiwiYXVkaXRpbmciOmZhbHNlLCJyZXN0cmljdGlvbi1wb2xpY2llcyI6W3sidHlwZSI6Ik5PX1JFU1RSSUNUSU9OX1RZUEUiLCJjb25maWciOltdLCJhY2Nlc3MtY29udHJvbCI6ImFsbG93In1dLCJhcHAtY29uZmlnIjp7ImFwcC1yZXN0cmljdGlvbiI6WyJkcm9wYm94IiwiYmFja3VwIiwiZGFzaCIsImRvY3NlbmQiLCJwYXBlciIsInBhc3N3b3JkcyIsInJlcGxheSIsInNpZ25hdHVyZXMiLCJ0cmFuc2ZlciJdLCJhcHAtYmxvY2tlZCI6W10sImFwcC1hbGxvd2VkIjpbXSwiYXBwLWN1c3RvbS1yZXN0cmljdGlvbiI6e319LCJhdXRoLWtleSI6IjE3NDQ4MDM1MTZfMGZlNTcwOWIzMGUzOGQ5ZWRkY2ExOTkzZWE2Y2U4YTgzZjU5NzUzMSIsInVzZXIta2V5IjoiMTc0NDgyNTA1OF80MTgyZDZkNjZiMWY4ZTcxOTBiZjdlN2I0ZmFhYjYyM2VkNTFlZmJhIiwiZHJvcGJveC1jdXN0b20tcmVzdHJpY3Rpb24iOnsiZHJvcGJveCI6eyJkaXNhYmxlX2ZpbGVfY29weSI6dHJ1ZSwiZGlzYWJsZV9maWxlX2RlbGV0ZSI6dHJ1ZX19LCJpYXQiOjE3NDU3Nzk5MjksImV4cCI6MTc0NzA3NTkyOX0.IfDV1m0FwARiuAEZvloBn8A00WVr2GgbcmCtDOJ3BaU`},
							},
							URL: &url.URL{
								Scheme: "https",
								Host:   "www.dropbox.com",
								Path:   "/saml_login",
							},
							Body: []byte(`SAMLResponse=JCQ2N3SllZZGFIUjBjSE02THk5d2NtOTRlUzV0YVc1cGIzSmhibWRsTG1OdmJTK0hCSDhBQUFFd0hRWURWUjBPQkJZRUZGc1B6QTVVM1BXYmNQVXdCUEtHVmFLeDlTTmtNQTBHQ1NxR1NJYjNEUUVCQlFVQUE0SUJBUUJqMEY5ZU5ZMTZWUUVLbE1DNXRoemhPOCs2TjZ3ZDNiM0dURDVuaEtsT0ErOWxVQXgxM0kwRGJtd0lMSHVkYzVxRFhkMjlBdTl4V1dOSFQxamlQcmVRR2IrVThqR3dSdmVxbHd4dUNkNnJaYVdDZ1pOQTRBOXZZelNpT014TXE4VEtDSXNXSEZLQXVnQnJuNG5qK3dFSGt5WWEvRGtpeURhNXNFU29JdWdzTllPYk9MOElUSlNYUUVES3YrTXlncVpMNytFaEdvQVQyK2pTenhlU3VoanFqQ3BSU1VqZHpFVzdVQmpVay91YlFQVEVJYnVKVDQvL2pDWCtMbFFxT1VCcjZlVWgxRllVTlJSNjNmOXRGa2hST3Y4SW9ETy9CZ1R5WkNGZVQ2cEs0aDRCazQ5Rjh5QUIwNFduSy80cTFOWUk2MnFEYWhuNFlmTnFNdHVBK1VVUjwvZHM6WDUwOUNlcnRpZmljYXRlPjwvZHM6WDUwOURhdGE%2BPC9kczpLZXlJbmZvPjwvZHM6U2lnbmF0dXJlPjxzYW1scDpTdGF0dXM%2BPHNhbWxwOlN0YXR1c0NvZGUgVmFsdWU9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpzdGF0dXM6U3VjY2VzcyIvPjwvc2FtbHA6U3RhdHVzPjxzYW1sOkFzc2VydGlvbiB4bWxuczpzYW1sPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXNzZXJ0aW9uIiBJRD0iX2JiMTFmOTZmY2U3NjExZGQ3YTUwZWQ5NTk2NDE2YTE3NDg3OWMwZmQwNCIgSXNzdWVJbnN0YW50PSIyMDI1LTA0LTI3VDE4OjUyOjA5LjI5MFoiIFZlcnNpb249IjIuMCI%2BPHNhbWw6SXNzdWVyPmh0dHBzOi8vbG9jYWwubWluaW9yYW5nZS5jb20vc2FtbC8zNTU5MDkvNjdmZjc3ZmU3YzdlZWMzZDViMGYyNmJiP2FwcF9uYW1lPWRyb3Bib3g8L3NhbWw6SXNzdWVyPjxzYW1sOlN1YmplY3Q%2BPHNhbWw6TmFtZUlEIEZvcm1hdD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6MS4xOm5hbWVpZC1mb3JtYXQ6ZW1haWxBZGRyZXNzIj5ydXNoaWtlc2hAYmFjb3QuaW48L3NhbWw6TmFtZUlEPjxzYW1sOlN1YmplY3RDb25maXJtYXRpb24gTWV0aG9kPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6Y206YmVhcmVyIj48c2FtbDpTdWJqZWN0Q29uZmlybWF0aW9uRGF0YSBJblJlc3BvbnNlVG89ImlkLWYzY2FmM2E5MjQ2NDQzODc4YTQ4YzRjNWFiZjM5ZTA1IiBOb3RPbk9yQWZ0ZXI9IjIwMjUtMDQtMjhUMTg6NTI6MDkuMjkwWiIgUmVjaXBpZW50PSJodHRwczovL3d3dy5kcm9wYm94LmNvbS9zYW1sX2xvZ2luIi8%2BPC9zYW1sOlN1YmplY3RDb25maXJtYXRpb24%2BPC9zYW1sOlN1YmplY3Q%2BPHNhbWw6Q29uZGl0aW9ucyBOb3RCZWZvcmU9IjIwMjUtMDQtMjdUMTg6NTI6MDkuMjkwWiIgTm90T25PckFmdGVyPSIyMDI1LTA0LTI4VDE4OjUyOjA5LjI5MFoiPjxzYW1sOkF1ZGllbmNlUmVzdHJpY3Rpb24%2BPHNhbWw6QXVkaWVuY2U%2BRHJvcGJveDwvc2FtbDpBdWRpZW5jZT48L3NhbWw6QXVkaWVuY2VSZXN0cmljdGlvbj48L3NhbWw6Q29uZGl0aW9ucz48c2FtbDpBdXRoblN0YXRlbWVudCBBdXRobkluc3RhbnQ9IjIwMjUtMDQtMjdUMTg6NTI6MDkuMjkwWiIgU2Vzc2lvbkluZGV4PSJna2NhcGRsbW5tY2trb2FrZGRqcG9uZWNla2twZGFpZmZnY21ubWNuIj48c2FtbDpBdXRobkNvbnRleHQ%2BPHNhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY%2BdXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOmFjOmNsYXNzZXM6UGFzc3dvcmRQcm90ZWN0ZWRUcmFuc3BvcnQ8L3NhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY%2BPC9zYW1sOkF1dGhuQ29udGV4dD48L3NhbWw6QXV0aG5TdGF0ZW1lbnQ%2BPHNhbWw6QXR0cmlidXRlU3RhdGVtZW50PjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJOYW1lSUQiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPnJ1c2hpa2VzaEBiYWNvdC5pbjwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJOYW1lSURGb3JtYXQiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPnVybjpvYXNpczpuYW1lczp0YzpTQU1MOjEuMTpuYW1laWQtZm9ybWF0OnVuc3BlY2lmaWVkPC9zYW1sOkF0dHJpYnV0ZVZhbHPD94bWwgdmVyc2lvbj0iMS4wIj8%2BPHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiIHhtbG5zOnhzPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxL1hNTFNjaGVtYSIgRGVzdGluYXRpb249Imh0dHBzOi8vd3d3LmRyb3Bib3guY29tL3NhbWxfbG9naW4iIElEPSJfMTExNTNkODU4ODI3Mjg4OTNiM2ZjOTQ4ZWQ2YjkzYTQ4OGI0NDYxYWM3IiBJblJlc3BvbnNlVG89ImlkLWYzY2FmM2E5MjQ2NDQzODc4YTQ4YzRjNWFiZjM5ZTA1IiBWZXJzaW9uPSIyLjAiIElzc3VlSW5zdGFudD0iMjAyNS0wNC0yN1QxODo1MjowOS4yOTBaIj48c2FtbDpJc3N1ZXIgeG1sbnM6c2FtbD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOmFzc2VydGlvbiI%2BaHR0cHM6Ly9sb2NhbC5taW5pb3JhbmdlLmNvbS9zYW1sLzM1NTkwOS82N2ZmNzdmZTdjN2VlYzNkNWIwZjI2YmI%2FYXBwX25hbWU9ZHJvcGJveDwvc2FtbDpJc3N1ZXI%2BPGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI%2BPGRzOlNpZ25lZEluZm8%2BPGRzOkNhbm9uaWNhbGl6YXRpb25NZXRob2QgQWxnb3JpdGhtPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxLzEwL3htbC1leGMtYzE0biMiLz48ZHM6U2lnbmF0dXJlTWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxkc2lnLW1vcmUjcnNhLXNoYTI1NiIvPjxkczpSZWZlcmVuY2UgVVJJPSIjXzExMTUzZDg1ODgyNzI4ODkzYjNmYzk0OGVkNmI5M2E0ODhiNDQ2MWFjNyI%2BPGRzOlRyYW5zZm9ybXM%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIi8%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMTAveG1sLWV4Yy1jMTRuIyIvPjwvZHM6VHJhbnNmb3Jtcz48ZHM6RGlnZXN0TWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxlbmMjc2hhMjU2Ii8%2BPGRzOkRpZ2VzdFZhbHVlPlY3MDYwTk1iTnJHRnN2NnJoTEdOSE9KY1JlZVJLNHdDQmxqN1RNbm5Genc9PC9kczpEaWdlc3RWYWx1ZT48L2RzOlJlZmVyZW5jZT48L2RzOlNpZ25lZEluZm8%2BPGRzOlNpZ25hdHVyZVZhbHVlPlpUSzdEeWRqZFd0TFJlVlJPeXFJTkFUT0FCQ0NGT1l0cDhaaU1vWkNLbmYzN091YkFYek82ckZaaEk2bnBqZkdtZUpSaTU2TnY2cGlFOEppWkZ3d3psVGR4a0F3RlpYcWFmeEsyK2drbitmY0FEMDFRT2JoaXRjWEZvdzBucHROdlZrZnluRFhVMFFXaVB5TVZtN1VuamNkb0l4RXRoNGwxTk12a0Q5SCtFUkd4U0JGVUFRN21yWVFmNmV4Zks1WE1hVlRrQkYwMHp5dlBFNUpDTU5KMVg2VFBsNlpDMVBwZ0NZbDBNd1JWNDBuaXY3NWRsOGlTWFZCYkk0ekxvTkxyWXJNMkJ1ME83UjU1UUJrUHMyS1VCWm1qdng1cU83Vmw4VHlkYlp5czFJVHUvWTlTM01OMC93dHY4Y1QrN0g1QWxqUTUxbGYrOWlVdGl5eEZUZHlGdz09PC9kczpTaWduYXR1cmVWYWx1ZT48ZHM6S2V5SW5mbz48ZHM6WDUwOURhdGE%2BPGRzOlg1MDlDZXJ0aWZpY2F0ZT5NSUlFM0RDQ0E4U2dBd0lCQWdJVUFkRStiOEJXNkx1UzdGbHBQY2FJSXcybDRhOHdEUVlKS29aSWh2Y05BUUVGQlFBd2djY3hUVEJMQmdOVkJBTVRSR2gwZEhCek9pOHZiRzlqWVd3dWJXbHVhVzl5WVc1blpTNWpiMjB2WW1GamEyVnVaQzh6TlRVNU1Ea3ZOamRtWmpjM1ptVTNZemRsWldNelpEVmlNR1l5Tm1KaU1Rc3dDUVlEVlFRR0V3SlZVekVPTUF3R0ExVUVDQk1GVkdWNFlYTXhEekFOQmdOVkJBY1RCa0YxYzNScGJqRXdNQzRHQTFVRUNoTW5iV2x1YVU5eVlXNW5aU0JUWldOMWNtbDBlU0JUYjJ4MWRHbHZibk1nVUhaMExpQk1kR1F1TVJZd0ZBWURWUVFMRXcxU1pYWmxjbk5sSUZCeWIzaDVNQjRYRFRJMU1EUXhOakV3TXpRd01Wb1hEVEkyTURReE5qRXdNelF3TVZvd2djY3hUVEJMQmdOVkJBTVRSR2gwZEhCek9pOHZiRzlqWVd3dWJXbHVhVzl5WVc1blpTNWpiMjB2WW1GamEyVnVaQzh6TlRVNU1Ea3ZOamRtWmpjM1ptVTNZemRsWldNelpEVmlNR1l5Tm1KaU1Rc3dDUVlEVlFRR0V3SlZVekVPTUF3R0ExVUVDQk1GVkdWNFlYTXhEekFOQmdOVkJBY1RCa0YxYzNScGJqRXdNQzRHQTFVRUNoTW5iV2x1YVU5eVlXNW5aU0JUWldOMWNtbDBlU0JUYjJ4MWRHbHZibk1nVUhaMExpQk1kR1F1TVJZd0ZBWURWUVFMRXcxU1pYWmxjbk5sSUZCeWIzaDVNSUlCSWpBTkJna3Foa2lHOXcwQkFRRUZBQU9DQVE4QU1JSUJDZ0tDQVFFQXNPSkxqbXF0cUlXWGhlNlhsWExVZ1JvanBGWlk2M3p4NENDZXAzc2VadDZmL0pzUy9jbnZsMXpGNHYxS2k0elNoeWQ1Vk9TeVRxNkdvRmYzaDhaU1lIdy8xYUcwUWM3NHBjejd1MW45TGdibkhQNitIZDR3S2RoT002Sy9RS3RxUS8yT3ZqaEx6SHptd3I3Y1YyVTJnTjN5allGNEE1M0hsZVdsbC9odDhlUXIybGV6S3pETVVyd0NqNUZhNERhNlorY0liamlYekg2Si9qdmJ5ZEV0L0hNZUQ5eVpWbWpKYWFFanB0cThnRE5CSDhsMjBrYk5MYms5TUNjTERMN2ZZUkJmTVFtVkFZMWRpSjdqVFkybmVVc1VUd1RWUXQzUjNRR1pZWnJNZkdEQ2JoYktER3ptYWpTSUsrT3IyR1h6NjlEVXZna1p1SUx6Y1pqc2lVN0d0d0lEQVFBQm80RzlNSUc2TUF3R0ExVWRFd1FGTUFNQkFmOHdDd1lEVlIwUEJBUURBZ0wwTURzR0ExVWRKUVEwTURJR0NDc0dBUVVGQndNQkJnZ3JCZ0VGQlFjREFnWUlLd1lCQlFVSEF3TUdDQ3NHQVFVRkJ3TUVCZ2dyQmdFRkJRY0RDREFSQmdsZ2hrZ0JodmhDQVFFRUJBTUNBUGN3TGdZRFZSMFVlPjwvc2FtbDpBdHRyaWJ1dGU%2BPHNhbWw6QXR0cmlidXRlIE5hbWU9ImZuYW1lIj48c2FtbDpBdHRyaWJ1dGVWYWx1ZSB4bWxuczp4c2k9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hLWluc3RhbmNlIiB4c2k6dHlwZT0ieHM6c3RyaW5nIj5ydXNoaWtlc2ggdGVzdDwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJncm91cHMiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPkRFRkFVTFQ8L3NhbWw6QXR0cmlidXRlVmFsdWU%2BPHNhbWw6QXR0cmlidXRlVmFsdWUgeG1sbnM6eHNpPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxL1hNTFNjaGVtYS1pbnN0YW5jZSIgeHNpOnR5cGU9InhzOnN0cmluZyI%2BZHJvcGJveDwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjwvc2FtbDpBdHRyaWJ1dGVTdGF0ZW1lbnQ%2BPC9zYW1sOkFzc2VydGlvbj48L3NhbWxwOlJlc3BvbnNlPg%3D%3D&RelayState=eyJrZXkiOiAid2ViX2xvZ2luIiwgImFyZ3MiOiB7Im11bHRpX2FjY291bnQiOiBmYWxzZSwgImV4cGVjdGVkX2VtYWlsIjogInJ1c2hpa2VzaEBiYWNvdC5pbiIsICJjb250IjogIi8iLCAicmVtZW1iZXJfbWUiOiB0cnVlfSwgInByb3ZpZGVyX3VybCI6ICJodHRwczovL2xvY2FsLm1pbmlvcmFuZ2UuY29tL3NhbWwvMzU1OTA5LzY3ZmY3N2ZlN2M3ZWVjM2Q1YjBmMjZiYi9sb2dpbj9hcHBfbmFtZT1kcm9wYm94IiwgInNlc3Npb25fdG9rZW4iOiAiQWo0Ymh1N1ItckZWVjhWaUxTdXdDZVY3Qm5OZ3h0SkYtUml4TzZYaHRmRGFGdyJ9&username=rushikesh%40bacot.in`),
						},
					},
					uuid:  "cnVzaGlrZXNoQGJhY290Lmlu",
					rcuid: "c8805ee7-2898-47d1-b061-ef96cec031af",
				},
			},
			testExpectedOutput: OutputExpectedStructure{
				samlRequestModifierExcepted: SamlRequestModifierDropbox{
					flow: &proxy.Flow{
						Request: &proxy.Request{
							Body: []byte(`RelayState=eyJrZXkiOiAid2ViX2xvZ2luIiwgImFyZ3MiOiB7Im11bHRpX2FjY291bnQiOiBmYWxzZSwgImV4cGVjdGVkX2VtYWlsIjogInJ1c2hpa2VzaEBiYWNvdC5pbiIsICJjb250IjogIi8iLCAicmVtZW1iZXJfbWUiOiB0cnVlfSwgInByb3ZpZGVyX3VybCI6ICJodHRwczovL2xvY2FsLm1pbmlvcmFuZ2UuY29tL3NhbWwvMzU1OTA5LzY3ZmY3N2ZlN2M3ZWVjM2Q1YjBmMjZiYi9sb2dpbj9hcHBfbmFtZT1kcm9wYm94IiwgInNlc3Npb25fdG9rZW4iOiAiQWo0Ymh1N1ItckZWVjhWaUxTdXdDZVY3Qm5OZ3h0SkYtUml4TzZYaHRmRGFGdyJ9&SAMLResponse=PD94bWwgdmVyc2lvbj0iMS4wIj8%2BPHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiIHhtbG5zOnhzPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxL1hNTFNjaGVtYSIgRGVzdGluYXRpb249Imh0dHBzOi8vd3d3LmRyb3Bib3guY29tL3NhbWxfbG9naW4iIElEPSJfMTExNTNkODU4ODI3Mjg4OTNiM2ZjOTQ4ZWQ2YjkzYTQ4OGI0NDYxYWM3IiBJblJlc3BvbnNlVG89ImlkLWYzY2FmM2E5MjQ2NDQzODc4YTQ4YzRjNWFiZjM5ZTA1IiBWZXJzaW9uPSIyLjAiIElzc3VlSW5zdGFudD0iMjAyNS0wNC0yN1QxODo1MjowOS4yOTBaIj48c2FtbDpJc3N1ZXIgeG1sbnM6c2FtbD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOmFzc2VydGlvbiI%2BaHR0cHM6Ly9sb2NhbC5taW5pb3JhbmdlLmNvbS9zYW1sLzM1NTkwOS82N2ZmNzdmZTdjN2VlYzNkNWIwZjI2YmI%2FYXBwX25hbWU9ZHJvcGJveDwvc2FtbDpJc3N1ZXI%2BPGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI%2BPGRzOlNpZ25lZEluZm8%2BPGRzOkNhbm9uaWNhbGl6YXRpb25NZXRob2QgQWxnb3JpdGhtPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxLzEwL3htbC1leGMtYzE0biMiLz48ZHM6U2lnbmF0dXJlTWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxkc2lnLW1vcmUjcnNhLXNoYTI1NiIvPjxkczpSZWZlcmVuY2UgVVJJPSIjXzExMTUzZDg1ODgyNzI4ODkzYjNmYzk0OGVkNmI5M2E0ODhiNDQ2MWFjNyI%2BPGRzOlRyYW5zZm9ybXM%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIi8%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMTAveG1sLWV4Yy1jMTRuIyIvPjwvZHM6VHJhbnNmb3Jtcz48ZHM6RGlnZXN0TWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxlbmMjc2hhMjU2Ii8%2BPGRzOkRpZ2VzdFZhbHVlPlY3MDYwTk1iTnJHRnN2NnJoTEdOSE9KY1JlZVJLNHdDQmxqN1RNbm5Genc9PC9kczpEaWdlc3RWYWx1ZT48L2RzOlJlZmVyZW5jZT48L2RzOlNpZ25lZEluZm8%2BPGRzOlNpZ25hdHVyZVZhbHVlPlpUSzdEeWRqZFd0TFJlVlJPeXFJTkFUT0FCQ0NGT1l0cDhaaU1vWkNLbmYzN091YkFYek82ckZaaEk2bnBqZkdtZUpSaTU2TnY2cGlFOEppWkZ3d3psVGR4a0F3RlpYcWFmeEsyK2drbitmY0FEMDFRT2JoaXRjWEZvdzBucHROdlZrZnluRFhVMFFXaVB5TVZtN1VuamNkb0l4RXRoNGwxTk12a0Q5SCtFUkd4U0JGVUFRN21yWVFmNmV4Zks1WE1hVlRrQkYwMHp5dlBFNUpDTU5KMVg2VFBsNlpDMVBwZ0NZbDBNd1JWNDBuaXY3NWRsOGlTWFZCYkk0ekxvTkxyWXJNMkJ1ME83UjU1UUJrUHMyS1VCWm1qdng1cU83Vmw4VHlkYlp5czFJVHUvWTlTM01OMC93dHY4Y1QrN0g1QWxqUTUxbGYrOWlVdGl5eEZUZHlGdz09PC9kczpTaWduYXR1cmVWYWx1ZT48ZHM6S2V5SW5mbz48ZHM6WDUwOURhdGE%2BPGRzOlg1MDlDZXJ0aWZpY2F0ZT5NSUlFM0RDQ0E4U2dBd0lCQWdJVUFkRStiOEJXNkx1UzdGbHBQY2FJSXcybDRhOHdEUVlKS29aSWh2Y05BUUVGQlFBd2djY3hUVEJMQmdOVkJBTVRSR2gwZEhCek9pOHZiRzlqWVd3dWJXbHVhVzl5WVc1blpTNWpiMjB2WW1GamEyVnVaQzh6TlRVNU1Ea3ZOamRtWmpjM1ptVTNZemRsWldNelpEVmlNR1l5Tm1KaU1Rc3dDUVlEVlFRR0V3SlZVekVPTUF3R0ExVUVDQk1GVkdWNFlYTXhEekFOQmdOVkJBY1RCa0YxYzNScGJqRXdNQzRHQTFVRUNoTW5iV2x1YVU5eVlXNW5aU0JUWldOMWNtbDBlU0JUYjJ4MWRHbHZibk1nVUhaMExpQk1kR1F1TVJZd0ZBWURWUVFMRXcxU1pYWmxjbk5sSUZCeWIzaDVNQjRYRFRJMU1EUXhOakV3TXpRd01Wb1hEVEkyTURReE5qRXdNelF3TVZvd2djY3hUVEJMQmdOVkJBTVRSR2gwZEhCek9pOHZiRzlqWVd3dWJXbHVhVzl5WVc1blpTNWpiMjB2WW1GamEyVnVaQzh6TlRVNU1Ea3ZOamRtWmpjM1ptVTNZemRsWldNelpEVmlNR1l5Tm1KaU1Rc3dDUVlEVlFRR0V3SlZVekVPTUF3R0ExVUVDQk1GVkdWNFlYTXhEekFOQmdOVkJBY1RCa0YxYzNScGJqRXdNQzRHQTFVRUNoTW5iV2x1YVU5eVlXNW5aU0JUWldOMWNtbDBlU0JUYjJ4MWRHbHZibk1nVUhaMExpQk1kR1F1TVJZd0ZBWURWUVFMRXcxU1pYWmxjbk5sSUZCeWIzaDVNSUlCSWpBTkJna3Foa2lHOXcwQkFRRUZBQU9DQVE4QU1JSUJDZ0tDQVFFQXNPSkxqbXF0cUlXWGhlNlhsWExVZ1JvanBGWlk2M3p4NENDZXAzc2VadDZmL0pzUy9jbnZsMXpGNHYxS2k0elNoeWQ1Vk9TeVRxNkdvRmYzaDhaU1lIdy8xYUcwUWM3NHBjejd1MW45TGdibkhQNitIZDR3S2RoT002Sy9RS3RxUS8yT3ZqaEx6SHptd3I3Y1YyVTJnTjN5allGNEE1M0hsZVdsbC9odDhlUXIybGV6S3pETVVyd0NqNUZhNERhNlorY0liamlYekg2Si9qdmJ5ZEV0L0hNZUQ5eVpWbWpKYWFFanB0cThnRE5CSDhsMjBrYk5MYms5TUNjTERMN2ZZUkJmTVFtVkFZMWRpSjdqVFkybmVVc1VUd1RWUXQzUjNRR1pZWnJNZkdEQ2JoYktER3ptYWpTSUsrT3IyR1h6NjlEVXZna1p1SUx6Y1pqc2lVN0d0d0lEQVFBQm80RzlNSUc2TUF3R0ExVWRFd1FGTUFNQkFmOHdDd1lEVlIwUEJBUURBZ0wwTURzR0ExVWRKUVEwTURJR0NDc0dBUVVGQndNQkJnZ3JCZ0VGQlFjREFnWUlLd1lCQlFVSEF3TUdDQ3NHQVFVRkJ3TUVCZ2dyQmdFRkJRY0RDREFSQmdsZ2hrZ0JodmhDQVFFRUJBTUNBUGN3TGdZRFZSMFJCQ2N3SllZZGFIUjBjSE02THk5d2NtOTRlUzV0YVc1cGIzSmhibWRsTG1OdmJTK0hCSDhBQUFFd0hRWURWUjBPQkJZRUZGc1B6QTVVM1BXYmNQVXdCUEtHVmFLeDlTTmtNQTBHQ1NxR1NJYjNEUUVCQlFVQUE0SUJBUUJqMEY5ZU5ZMTZWUUVLbE1DNXRoemhPOCs2TjZ3ZDNiM0dURDVuaEtsT0ErOWxVQXgxM0kwRGJtd0lMSHVkYzVxRFhkMjlBdTl4V1dOSFQxamlQcmVRR2IrVThqR3dSdmVxbHd4dUNkNnJaYVdDZ1pOQTRBOXZZelNpT014TXE4VEtDSXNXSEZLQXVnQnJuNG5qK3dFSGt5WWEvRGtpeURhNXNFU29JdWdzTllPYk9MOElUSlNYUUVES3YrTXlncVpMNytFaEdvQVQyK2pTenhlU3VoanFqQ3BSU1VqZHpFVzdVQmpVay91YlFQVEVJYnVKVDQvL2pDWCtMbFFxT1VCcjZlVWgxRllVTlJSNjNmOXRGa2hST3Y4SW9ETy9CZ1R5WkNGZVQ2cEs0aDRCazQ5Rjh5QUIwNFduSy80cTFOWUk2MnFEYWhuNFlmTnFNdHVBK1VVUjwvZHM6WDUwOUNlcnRpZmljYXRlPjwvZHM6WDUwOURhdGE%2BPC9kczpLZXlJbmZvPjwvZHM6U2lnbmF0dXJlPjxzYW1scDpTdGF0dXM%2BPHNhbWxwOlN0YXR1c0NvZGUgVmFsdWU9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpzdGF0dXM6U3VjY2VzcyIvPjwvc2FtbHA6U3RhdHVzPjxzYW1sOkFzc2VydGlvbiB4bWxuczpzYW1sPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXNzZXJ0aW9uIiBJRD0iX2JiMTFmOTZmY2U3NjExZGQ3YTUwZWQ5NTk2NDE2YTE3NDg3OWMwZmQwNCIgSXNzdWVJbnN0YW50PSIyMDI1LTA0LTI3VDE4OjUyOjA5LjI5MFoiIFZlcnNpb249IjIuMCI%2BPHNhbWw6SXNzdWVyPmh0dHBzOi8vbG9jYWwubWluaW9yYW5nZS5jb20vc2FtbC8zNTU5MDkvNjdmZjc3ZmU3YzdlZWMzZDViMGYyNmJiP2FwcF9uYW1lPWRyb3Bib3g8L3NhbWw6SXNzdWVyPjxzYW1sOlN1YmplY3Q%2BPHNhbWw6TmFtZUlEIEZvcm1hdD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6MS4xOm5hbWVpZC1mb3JtYXQ6ZW1haWxBZGRyZXNzIj5ydXNoaWtlc2hAYmFjb3QuaW48L3NhbWw6TmFtZUlEPjxzYW1sOlN1YmplY3RDb25maXJtYXRpb24gTWV0aG9kPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6Y206YmVhcmVyIj48c2FtbDpTdWJqZWN0Q29uZmlybWF0aW9uRGF0YSBJblJlc3BvbnNlVG89ImlkLWYzY2FmM2E5MjQ2NDQzODc4YTQ4YzRjNWFiZjM5ZTA1IiBOb3RPbk9yQWZ0ZXI9IjIwMjUtMDQtMjhUMTg6NTI6MDkuMjkwWiIgUmVjaXBpZW50PSJodHRwczovL3d3dy5kcm9wYm94LmNvbS9zYW1sX2xvZ2luIi8%2BPC9zYW1sOlN1YmplY3RDb25maXJtYXRpb24%2BPC9zYW1sOlN1YmplY3Q%2BPHNhbWw6Q29uZGl0aW9ucyBOb3RCZWZvcmU9IjIwMjUtMDQtMjdUMTg6NTI6MDkuMjkwWiIgTm90T25PckFmdGVyPSIyMDI1LTA0LTI4VDE4OjUyOjA5LjI5MFoiPjxzYW1sOkF1ZGllbmNlUmVzdHJpY3Rpb24%2BPHNhbWw6QXVkaWVuY2U%2BRHJvcGJveDwvc2FtbDpBdWRpZW5jZT48L3NhbWw6QXVkaWVuY2VSZXN0cmljdGlvbj48L3NhbWw6Q29uZGl0aW9ucz48c2FtbDpBdXRoblN0YXRlbWVudCBBdXRobkluc3RhbnQ9IjIwMjUtMDQtMjdUMTg6NTI6MDkuMjkwWiIgU2Vzc2lvbkluZGV4PSJna2NhcGRsbW5tY2trb2FrZGRqcG9uZWNla2twZGFpZmZnY21ubWNuIj48c2FtbDpBdXRobkNvbnRleHQ%2BPHNhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY%2BdXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOmFjOmNsYXNzZXM6UGFzc3dvcmRQcm90ZWN0ZWRUcmFuc3BvcnQ8L3NhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY%2BPC9zYW1sOkF1dGhuQ29udGV4dD48L3NhbWw6QXV0aG5TdGF0ZW1lbnQ%2BPHNhbWw6QXR0cmlidXRlU3RhdGVtZW50PjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJOYW1lSUQiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPnJ1c2hpa2VzaEBiYWNvdC5pbjwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJOYW1lSURGb3JtYXQiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPnVybjpvYXNpczpuYW1lczp0YzpTQU1MOjEuMTpuYW1laWQtZm9ybWF0OnVuc3BlY2lmaWVkPC9zYW1sOkF0dHJpYnV0ZVZhbHVlPjwvc2FtbDpBdHRyaWJ1dGU%2BPHNhbWw6QXR0cmlidXRlIE5hbWU9ImZuYW1lIj48c2FtbDpBdHRyaWJ1dGVWYWx1ZSB4bWxuczp4c2k9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hLWluc3RhbmNlIiB4c2k6dHlwZT0ieHM6c3RyaW5nIj5ydXNoaWtlc2ggdGVzdDwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJncm91cHMiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIHhzaTp0eXBlPSJ4czpzdHJpbmciPkRFRkFVTFQ8L3NhbWw6QXR0cmlidXRlVmFsdWU%2BPHNhbWw6QXR0cmlidXRlVmFsdWUgeG1sbnM6eHNpPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxL1hNTFNjaGVtYS1pbnN0YW5jZSIgeHNpOnR5cGU9InhzOnN0cmluZyI%2BZHJvcGJveDwvc2FtbDpBdHRyaWJ1dGVWYWx1ZT48L3NhbWw6QXR0cmlidXRlPjwvc2FtbDpBdHRyaWJ1dGVTdGF0ZW1lbnQ%2BPC9zYW1sOkFzc2VydGlvbj48L3NhbWxwOlJlc3BvbnNlPg%3D%3D&username=rushikesh%40bacot.in`),
						},
					},
				},
			},
			testReceivedOutput: OutputReceivedStructure{
				samlRequestModifierReceived: SamlRequestModifierDropbox{
					flow: &proxy.Flow{},
				},
			},
			description: "This test case checks the correctness of saml response after decoding the response",
		},
	},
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
