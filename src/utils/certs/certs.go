package certs

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"os"
	"sync"

	"github.com/aldisti/go-saml-idp/config"
	"github.com/crewjam/saml"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

type keystore struct {
	Certificate *x509.Certificate
	PrivateKey  *rsa.PrivateKey
	sigCtx      *dsig.SigningContext
}

var (
	ts   *keystore = nil
	once sync.Once
)

func Get() *keystore {
	if ts != nil {
		return ts
	}
	once.Do(func() {
		cfg := config.Get()

		certificate, err := loadCertificate(cfg.Certs.Cert)
		if err != nil {
			panic(fmt.Errorf("Failed to load certificate: %w", err))
		}

		privateKey, err := loadPrivateKey(cfg.Certs.Key)
		if err != nil {
			panic(fmt.Errorf("Failed to load private key: %w", err))
		}

		sigCtx, err := dsig.NewSigningContext(privateKey, [][]byte{certificate.Raw})
		if err != nil {
			panic(fmt.Errorf("Failed to create signing context: %w", err))
		}
		// Use exclusive C14N canonicalization (http://www.w3.org/2001/10/xml-exc-c14n#)
		sigCtx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

		ts = &keystore{
			Certificate: certificate,
			PrivateKey:  privateKey,
			sigCtx:      sigCtx,
		}
	})
	return ts
}

func SignAssertion(assertion *etree.Element) (*etree.Element, error) {

	doc := etree.NewDocumentWithRoot(assertion)
	assertionXml, _ := doc.WriteToBytes()

	var a saml.Assertion
	if err := xml.Unmarshal(assertionXml, &a); err != nil {
		return nil, err
	}

	signedDoc, err := ts.sigCtx.SignEnveloped(a.Element())
	if err != nil {
		return nil, fmt.Errorf("Failed to sign assertion: %w", err)
	}
	return signedDoc, nil
}

func SignResponse(response *etree.Document) (*etree.Element, error) {

	assertionIndex, err := FindElementIndexByTag(response.Root(), "Assertion")
	if err != nil {
		return nil, err
	}

	assertion := response.Root().ChildElements()[assertionIndex]
	signedAssertion, err := SignAssertion(assertion)
	if err != nil {
		return nil, err
	}
	response.Root().RemoveChildAt(assertionIndex)
	response.Root().InsertChildAt(assertionIndex, signedAssertion)

	signedDoc, err := ts.sigCtx.SignEnveloped(response.Root())
	if err != nil {
		return nil, fmt.Errorf("Failed to sign response: %w", err)
	}
	return signedDoc, nil
}

func FindElementIndexByTag(root *etree.Element, tag string) (int, error) {
	if root == nil {
		return -1, fmt.Errorf("Element is null")
	}
	for i, child := range root.ChildElements() {
		if child.Tag == tag {
			return i, nil
		}
	}
	return -1, fmt.Errorf("Cannot find element with tag: %s", tag)
}

func loadCertificate(path string) (*x509.Certificate, error) {
	block, err := getPemBlock(path)
	if err != nil {
		return nil, err
	} else if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("Invalid PEM block type %s for certificate", block.Type)
	}

	return x509.ParseCertificate(block.Bytes)
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	block, err := getPemBlock(path)
	if err != nil {
		return nil, err
	}

	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		return normalizePrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("Unsupported private key type %s", block.Type)
	}
}

func normalizePrivateKey(block []byte) (*rsa.PrivateKey, error) {
	key, err := x509.ParsePKCS8PrivateKey(block)
	if err != nil {
		return nil, err
	}
	if rsaKey, ok := key.(*rsa.PrivateKey); !ok {
		return nil, fmt.Errorf("PKCS8 key is not an RSA private key")
	} else {
		return rsaKey, nil
	}
}

func getPemBlock(path string) (*pem.Block, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("Missing PEM block in %s", path)
	}
	return block, nil
}
