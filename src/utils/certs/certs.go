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

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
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

		ts = &keystore{
			Certificate: certificate,
			PrivateKey:  privateKey,
			sigCtx:      sigCtx,
		}
	})
	return ts
}

func SignAssertion(assertion *saml.Assertion) (*etree.Element, error) {
	assertionBytes, err := xml.Marshal(assertion)
	if err != nil {
		return nil, fmt.Errorf("Failed to marshal assertion: %w", err)
	}

	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(assertionBytes); err != nil {
		return nil, fmt.Errorf("Failed to read document: %w", err)
	}

	signedDoc, err := ts.sigCtx.SignEnveloped(doc.Root())
	if err != nil {
		return nil, fmt.Errorf("Failed to sign doc: %w", err)
	}

	return signedDoc, nil
}

func SignResponse(response *etree.Document) ([]byte, error) {
	signedDoc, err := ts.sigCtx.SignEnveloped(response.Root())
	if err != nil {
		return nil, fmt.Errorf("Failed to sign response: %w", err)
	}

	// Convert etree.Element back to bytes
	signedDocument := etree.NewDocument()
	signedDocument.SetRoot(signedDoc)
	signedXml, err := signedDocument.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("Failed to write signed response to bytes: %w", err)
	}

	return signedXml, nil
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
