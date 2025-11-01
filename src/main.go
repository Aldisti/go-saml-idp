package main

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"os"

	"github.com/aldisti/go-saml-idp/config"
	"github.com/aldisti/go-saml-idp/html"
	"github.com/aldisti/go-saml-idp/utils"
	"github.com/aldisti/go-saml-idp/utils/certs"
)

func ssoHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	relayState := r.Form.Get("RelayState")
	samlRequest := r.Form.Get("SAMLRequest")

	response, destination, err := utils.HandleRequest([]byte(samlRequest))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	for name, value := range config.Get().Http.Headers {
		w.Header().Set(name, value)
	}
	html.WriteResponseForm(w, relayState, string(response), destination)
}

func metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	idp, err := utils.CreateIdentityProvider()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	metadataXml, err := xml.Marshal(idp.Metadata())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-type", "text/xml")
	w.Write(metadataXml)
}

func catchAll(w http.ResponseWriter, r *http.Request) {
	html.WriteIndex(w)
}

func main() {

	if len(os.Args) != 2 {
		fmt.Printf("Error: usage %s /path/to/config.json\n", os.Args[0])
		return
	}

	config.Load(os.Args[1]) // load the configuration file
	fmt.Println("Configuration file loaded")
	cfgHttp := config.Get().Http
	certs.Get()
	utils.SetupUsers()

	http.HandleFunc(cfgHttp.ContextPath+"/sso", ssoHandler)
	http.HandleFunc(cfgHttp.ContextPath+"/metadata", metadata)
	http.HandleFunc("/", catchAll)

	addr := fmt.Sprintf("0.0.0.0:%d", cfgHttp.Port)
	fmt.Printf("Server listening on %s as %s\n", addr, cfgHttp.ViewUrl)

	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Printf("Server failed: %v\n", err)
	}
}
