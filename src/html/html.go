package html

import (
	"fmt"
	"net/http"

	"github.com/aldisti/go-saml-idp/config"
)

var beforeUrl []byte = []byte(`
<!DOCTYPE html>
<html>
	<head>
		<title>SAML Response</title>
		<meta charset="UTF-8">
	</head>
	<body onload="document.forms[0].submit()">
		<form method="POST" action="
`)
var beforeResponse []byte = []byte(`"><input type="hidden" name="SAMLResponse" value="`)
var beforeRelayState []byte = []byte(`"/><input type="hidden" name="RelayState" value="`)
var afterRelayState []byte = []byte(`"/>
			<noscript>
				<div style="text-align: center; padding: 20px;">
					<p>JavaScript is disabled. Please click the button below to continue.</p>
					<input type="submit" value="Continue to Service Provider" style="padding: 10px 20px; font-size: 16px;"/>
				</div>
			</noscript>
		</form>
	</body>
</html>
`)

func WriteResponseForm(writer http.ResponseWriter, relayState, response, url string) {
	writer.Write(beforeUrl)
	writer.Write([]byte(url))
	writer.Write(beforeResponse)
	writer.Write([]byte(response))
	writer.Write(beforeRelayState)
	writer.Write([]byte(relayState))
	writer.Write(afterRelayState)
}

var index string = `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>%s</title>
    <style>
        body {font-family: Arial, sans-serif;margin: 50px auto;padding: 20px; text-align: center}
        .link-section {margin: 15px 0;}
        .link-section strong {display: inline-block;}
        a {color: #0066cc;text-decoration: none;}
        a:hover {text-decoration: underline;}
    </style>
</head>
<body>
	<div>
		<h1>SSO Endpoints</h1>
		<div class="link-section">
			<strong>SSO:</strong>
			<a href="%s" target="_blank">%s</a>
		</div>
		<div class="link-section">
			<strong>Metadata:</strong>
			<a href="%s" target="_blank">%s</a>
		</div>
	</div>
</body>
</html>
`

func WriteIndex(writer http.ResponseWriter) {
	cfg := config.Get().Http

	writer.Write(fmt.Appendf(
		nil, index, cfg.ViewUrl,
		cfg.ViewUrl+"/sso", cfg.ViewUrl+"/sso",
		cfg.ViewUrl+"/metadata", cfg.ViewUrl+"/metadata",
	))
}
