// cmd/ideco-mock/main.go
// Локальный фейковый Ideco по спеке: самоподписанный сертификат, порт 8443.
// Запуск без стенда: go run ./cmd/ideco-mock — затем против него работают
// идеко-инспектор и агент. Сертификат пишется в output/ideco/ca.pem.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"migrator-go/internal/idecomock"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "адрес фейкового сервера")
	out := flag.String("out", "output/ideco", "каталог для ca.pem")
	flag.Parse()

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Println("ADDR:", err)
		os.Exit(2)
	}
	tlsCert, certPEM, err := selfSigned(host)
	if err != nil {
		fmt.Println("CERT:", err)
		os.Exit(2)
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		fmt.Println("OUT:", err)
		os.Exit(2)
	}
	caPath := filepath.Join(*out, "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o640); err != nil {
		fmt.Println("OUT:", err)
		os.Exit(2)
	}
	fmt.Println("MOCK: фейковый Ideco NGFW (spec classic v23)")
	fmt.Println("MOCK: CA сохранён в", caPath)
	fmt.Println("MOCK: пример подключения:")
	fmt.Printf("  export IDECO_BASE_URL=https://%s\n", *addr)
	fmt.Println("  export IDECO_LOGIN=admin")
	fmt.Println("  export IDECO_PASSWORD='ЛюбойНепустойПароль'") // scan-ok: podskazka po peremennoy okruzheniya, ne uchetnye dannye
	fmt.Printf("  export IDECO_CA_FILE=%s\n", caPath)
	fmt.Println("  go run ./cmd/ideco-inspect")
	fmt.Println("MOCK: пароль в файл не пишем, только в переменные окружения")

	srv := &http.Server{
		Addr:      *addr,
		Handler:   idecomock.New(),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
	}
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		fmt.Println("SERVE:", err)
		os.Exit(1)
	}
}

// selfSigned генерирует самоподписанный сертификат для хоста (IP или имя).
// Клиент проверяет его через IDECO_CA_FILE; InsecureSkipVerify не используется.
func selfSigned(host string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ideco-mock"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, certPEM, nil
}
