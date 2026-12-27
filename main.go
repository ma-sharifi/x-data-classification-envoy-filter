// Command filter logs every HTTP exchange that passes through Envoy, redacted by the x-data-classification
// annotations in an OpenAPI document. It runs next to Envoy as a separate process.
//
// Usage: filter config.yaml. Exchanges go to stdout, everything else to stderr.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"

	"github.com/ma-sharifi/x-data-classification-envoy-filter/internal/extproc"
	"github.com/ma-sharifi/x-data-classification-envoy-filter/internal/policy"
)

type config struct {
	Listen  string   `yaml:"listen"`  // host:port; loopback when the filter is a sidecar of Envoy
	OpenAPI string   `yaml:"openapi"` // path of the OpenAPI document, relative to the config file
	Safe    []string `yaml:"safe"`    // values that may be logged as they are
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: filter config.yaml")
	}
	if err := run(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func run(configFile string) error {
	settings, err := readConfig(configFile)
	if err != nil {
		return err
	}
	spec, err := policy.LoadSpec(filepath.Join(filepath.Dir(configFile), settings.OpenAPI))
	if err != nil {
		return err
	}
	for _, problem := range spec.Problems {
		log.Println("invalid annotation, fully masked:", problem)
	}

	listener, err := net.Listen("tcp", settings.Listen)
	if err != nil {
		return err
	}
	server := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(server, &extproc.Server{Logger: &extproc.Logger{
		Spec:     spec,
		Redactor: policy.NewRedactor(policy.Masker{TokenSecret: tokenSecret()}, settings.Safe),
		Write:    writeLine,
	}})

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// Lets calls in progress finish and be logged.
	context.AfterFunc(stop, server.GracefulStop)
	log.Println("listening on", listener.Addr())
	return server.Serve(listener)
}

func readConfig(file string) (config, error) {
	var settings config
	raw, err := os.ReadFile(file)
	if err != nil {
		return settings, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&settings); err != nil {
		return settings, err
	}
	if settings.Listen == "" || settings.OpenAPI == "" {
		return settings, errors.New(file + ": listen and openapi are required")
	}
	return settings, nil
}

// writeLine stops the filter if the log cannot be written: such a filter is as good as down. Envoy then
// sees the connection close and counts every call it lets through; both raise an alert.
func writeLine(line []byte) {
	if _, err := os.Stdout.Write(line); err != nil {
		log.Fatal("cannot write the log, stopping: ", err)
	}
}

func tokenSecret() []byte {
	if secret := strings.TrimSpace(os.Getenv("TOKEN_SECRET")); secret != "" {
		return []byte(secret)
	}
	log.Println("TOKEN_SECRET is not set: tokens will change on every restart")
	random := make([]byte, 32)
	rand.Read(random)
	return random
}
