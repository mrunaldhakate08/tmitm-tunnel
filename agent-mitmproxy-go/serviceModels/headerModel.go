package serviceModels

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

type HeaderInfo struct {
	ContentType     string
	ContentEncoding string
	ContentLength   *int64
}

func NewHeaderInfo(flow *proxy.Flow) *HeaderInfo {
	return &HeaderInfo{
		ContentType:     flow.Response.Header.Get("Content-Type"),
		ContentEncoding: flow.Response.Header.Get("Content-Encoding"),
		ContentLength:   new(int64),
	}
}
