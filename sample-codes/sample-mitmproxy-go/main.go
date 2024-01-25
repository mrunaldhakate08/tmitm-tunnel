package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	rawLog "log"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/kardianos/mitmproxy/addon"
	"github.com/kardianos/mitmproxy/cert"
	"github.com/kardianos/mitmproxy/proxy"
	"github.com/kardianos/mitmproxy/web"
	log "github.com/sirupsen/logrus"
)

type Config struct {
	debug    int
	version  bool
	certPath string

	addr         string
	webAddr      string
	ssl_insecure bool

	dump      string // dump filename
	dumpLevel int    // dump level

	mapperDir string
}

func loadConfig() *Config {
	config := new(Config)

	flag.IntVar(&config.debug, "debug", 0, "debug mode: 1 - print debug log, 2 - show debug from")
	flag.BoolVar(&config.version, "version", false, "show version")
	flag.StringVar(&config.addr, "addr", ":8000", "proxy listen addr")
	flag.StringVar(&config.webAddr, "web_addr", ":9081", "web interface listen addr")
	flag.BoolVar(&config.ssl_insecure, "ssl_insecure", false, "not verify upstream server SSL/TLS certificates.")
	flag.StringVar(&config.dump, "dump", "", "dump filename")
	flag.IntVar(&config.dumpLevel, "dump_level", 1, "dump level: 0 - header, 1 - header + body")
	flag.StringVar(&config.mapperDir, "mapper_dir", "", "mapper files dirpath")
	flag.StringVar(&config.certPath, "cert_path", "./cert", "path of generate cert files")
	flag.Parse()

	return config
}

var titleRegexp = regexp.MustCompile("(<title>)(.*?)(</title>)")

type ChangeHtml struct {
	proxy.BaseAddon
}

type RewriteHost struct {
	proxy.BaseAddon
}

type changeReqBody struct {
	proxy.BaseAddon
}

func (a *changeReqBody) StreamRequestModifier(f *proxy.Flow, in io.Reader) io.Reader {
	fmt.Println(string(f.Request.Body))
	// Convert the request body to io.Reader
	bodyReader := bytes.NewReader(f.Request.Body)

	// Read the request body
	body, _ := ioutil.ReadAll(bodyReader)

	// Modify the request body here as needed
	modifiedBody := modifyBody(body)

	// Return the modified body as an io.Reader
	return ioutil.NopCloser(bytes.NewReader(modifiedBody))
}

// Your custom logic to modify the body
func modifyBody(body []byte) []byte {
	// Example: modify the body as per your requirements
	return []byte(`ajay=123&pratap=456`)
}

func (a *RewriteHost) Requestheaders(f *proxy.Flow) {
	fmt.Println(f.Request)
	f.Request.Header.Add("X-Access-Auth", "Weeeeeeeeeeeeeee")
	fmt.Println(f.Request.Header)
	fmt.Println(f.Request.URL.RawQuery)
}

func (c *ChangeHtml) Response(f *proxy.Flow) {
	contentType := f.Response.Header.Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		return
	}

	// change html <title> end with: " - go-mitmproxy"
	f.Response.ReplaceToDecodedBody()
	f.Response.Body = titleRegexp.ReplaceAll(f.Response.Body, []byte("${1}${2} - go-mitmproxy${3}"))
	f.Response.Header.Set("Content-Length", strconv.Itoa(len(f.Response.Body)))
	//fmt.Println(string(f.Response.Body))
}

func main() {
	config := loadConfig()

	if config.debug > 0 {
		rawLog.SetFlags(rawLog.LstdFlags | rawLog.Lshortfile)
		log.SetLevel(log.DebugLevel)
	} else {
		log.SetLevel(log.InfoLevel)
	}
	if config.debug == 2 {
		log.SetReportCaller(true)
	}
	log.SetOutput(os.Stdout)
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp: true,
	})

	l, err := cert.NewPathLoader(config.certPath)
	if err != nil {
		log.Fatal(err)
	}
	ca, err := cert.New(l)
	if err != nil {
		log.Fatal(err)
	}

	opts := &proxy.Options{
		Debug:                 config.debug,
		Addr:                  config.addr,
		StreamLargeBodies:     1024 * 1024 * 5,
		InsecureSkipVerifyTLS: config.ssl_insecure,
		CA:                    ca,
	}

	p, err := proxy.NewProxy(opts)
	if err != nil {
		log.Fatal(err)
	}

	if config.version {
		fmt.Println("go-mitmproxy: " + p.Version)
		os.Exit(0)
	}

	log.Infof("go-mitmproxy version %v\n", p.Version)

	p.AddAddon(&changeReqBody{})
	p.AddAddon(&RewriteHost{})
	p.AddAddon(&addon.LogAddon{})
	p.AddAddon(&ChangeHtml{})
	p.AddAddon(web.NewWebAddon(config.webAddr))

	if config.dump != "" {
		dumper := addon.NewDumperWithFilename(config.dump, config.dumpLevel)
		p.AddAddon(dumper)
	}

	if config.mapperDir != "" {
		mapper := addon.NewMapper(config.mapperDir)
		p.AddAddon(mapper)
	}

	log.Fatal(p.Start())
}
