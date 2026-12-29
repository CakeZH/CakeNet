package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const orcaPort = 6768
const localOrcaPort = 17668
const orcaLocal = "127.0.0.1:17668"
const orcaBackend = "127.0.0.1:6768"
const upgradeLimit = 8192

var errOrca = errors.New("Orca channel unavailable")

// Only pass the root WebSocket upgrade used by desktop Orca. Never
// terminate, parse or log Orca's encrypted application protocol. In
// particular, a browser Origin, plain HTTP, a proxy request, an alternate
// host or a pre-upgrade body must never reach the other machine.
func upgradeHeader(r *bufio.Reader) ([]byte, error) {
	var header []byte
	for len(header) < upgradeLimit {
		line, err := r.ReadSlice('\n')
		if err != nil || len(line) < 2 || len(header)+len(line) > upgradeLimit || line[len(line)-2] != '\r' {
			return nil, errOrca
		}
		for _, c := range line[:len(line)-2] {
			if c < 32 || c > 126 {
				return nil, errOrca
			}
		}
		header = append(header, line...)
		if len(line) == 2 {
			return header, nil
		}
	}
	return nil, errOrca
}
func checkClient(data []byte, host string) (string, error) {
	if !bytes.HasPrefix(data, []byte("GET / HTTP/1.1\r\n")) {
		return "", errOrca
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		return "", errOrca
	}
	defer req.Body.Close()
	if req.Method != "GET" || req.RequestURI != "/" || req.Host != host || req.ContentLength != 0 || len(req.TransferEncoding) > 0 || req.Close {
		return "", errOrca
	}
	for k, v := range req.Header {
		if len(v) != 1 {
			return "", errOrca
		}
		switch k {
		case "Upgrade", "Connection", "Sec-Websocket-Version", "Sec-Websocket-Key", "Sec-Websocket-Extensions", "User-Agent", "Accept-Encoding":
		default:
			return "", errOrca
		}
	}
	if !strings.EqualFold(req.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || req.Header.Get("Sec-WebSocket-Version") != "13" {
		return "", errOrca
	}
	key, err := base64.StdEncoding.Strict().DecodeString(req.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 {
		return "", errOrca
	}
	// RFC 6455 binds the upgrade reply to this particular request. The
	// standard uses SHA-1 here only for protocol identification, not trust.
	digest := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(digest[:]), nil
}
func checkServer(data []byte, accept string) error {
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return errOrca
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols || response.Proto != "HTTP/1.1" ||
		!strings.EqualFold(response.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(response.Header.Get("Connection"), "upgrade") ||
		accept == "" || len(response.Header.Values("Sec-WebSocket-Accept")) != 1 || response.Header.Get("Sec-WebSocket-Accept") != accept ||
		len(response.Header.Values("Connection")) != 1 || len(response.Header.Values("Upgrade")) != 1 || len(response.TransferEncoding) > 0 {
		return errOrca
	}
	return nil
}

type orcaUpgrade struct {
	reader *bufio.Reader
	header []byte
	accept string
}

func initialRequest(client net.Conn, host string) (orcaUpgrade, error) {
	if err := client.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return orcaUpgrade{}, err
	}
	reader := bufio.NewReaderSize(client, upgradeLimit)
	header, err := upgradeHeader(reader)
	if err != nil || reader.Buffered() != 0 {
		return orcaUpgrade{}, errOrca
	}
	accept, err := checkClient(header, host)
	if err != nil {
		return orcaUpgrade{}, err
	}
	return orcaUpgrade{reader, header, accept}, nil
}
func upgrade(client, server net.Conn, request orcaUpgrade) (*bufio.Reader, error) {
	if err := server.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return nil, err
	}
	if n, err := server.Write(request.header); err != nil || n != len(request.header) {
		return nil, errOrca
	}
	reader := bufio.NewReaderSize(server, upgradeLimit)
	h, err := upgradeHeader(reader)
	if err != nil || checkServer(h, request.accept) != nil {
		return nil, errOrca
	}
	if n, err := client.Write(h); err != nil || n != len(h) {
		return nil, errOrca
	}
	if server.SetDeadline(time.Time{}) != nil || client.SetDeadline(time.Time{}) != nil {
		return nil, errOrca
	}
	return reader, nil
}
func copyOrca(a, b net.Conn, ar, br *bufio.Reader) {
	done := make(chan struct{}, 2)
	relay := func(w net.Conn, r io.Reader) {
		io.Copy(w, r)
		done <- struct{}{}
	}
	go relay(a, br)
	go relay(b, ar)
	<-done
	a.Close()
	b.Close()
	<-done
}
