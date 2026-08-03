package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

const (
	serverAddr    = "127.0.0.1:8050"
	numOfClients  = 5
	numOfRequests = 5
	duration      = 200 * time.Millisecond
)

func loadTLSConfig() (*tls.Config, error) {
	caPath := os.Getenv("TTP_CA_FILE")
	if caPath == "" {
		caPath = "certs/server.crt"
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA file %s: %w", caPath, err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse CA certificate from %s", caPath)
	}

	return &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}, nil
}

func main() {
	tlsConfig, err := loadTLSConfig()
	if err != nil {
		log.Fatalf("Failed to configure TLS: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(numOfClients)

	for i := 0; i < numOfClients; i++ {
		go func(clientID int) {
			defer wg.Done()
			runClient(clientID, tlsConfig)
		}(i)
	}

	wg.Wait()
	log.Println("All clients have finished")
}

func runClient(clientID int, tlsConfig *tls.Config) {
	conn, err := tls.Dial("tcp", serverAddr, tlsConfig)
	if err != nil {
		log.Fatalf("Client %d: error connecting to server: %v", clientID, err)
	}
	defer conn.Close()

	log.Printf("Client %d connected to server", clientID)

	for i := 0; i < numOfRequests; i++ {
		message := fmt.Sprintf("Client %d: Message %d", clientID, i)

		if _, err := conn.Write([]byte(message)); err != nil {
			log.Fatalf("Client %d: error sending message: %v", clientID, err)
		}

		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			log.Printf("Client %d: failed to read response: %v\n", clientID, err)
			return
		}
		log.Printf("Client %d: Received response: %s\n", clientID, string(buffer[:n]))

		time.Sleep(duration)
	}
}
