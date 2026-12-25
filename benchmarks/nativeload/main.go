package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"time"
)

type request struct {
	Ticket  string            `json:"ticket"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type group struct {
	Name    string   `json:"name"`
	Pause   float64  `json:"pause_s"`
	Clients []string `json:"clients"`
}

type plan struct {
	URL     string  `json:"url"`
	Seconds float64 `json:"seconds"`
	Groups  []group `json:"groups"`
}

type output struct {
	Calls     map[string][][3]any `json:"calls"`
	Client    map[string][3]int64 `json:"client"`
	Bytes     map[string]int      `json:"bytes"`
	Exhausted map[string]int      `json:"exhausted"`
	Failures  []string            `json:"failures"`
}

const (
	legacyProtocol = "2025-11-25"
	modernProtocol = "2026-07-28"
)

var refusals = map[string]bool{}

func init() {
	for _, reason := range strings.Split("malformed_request unknown_tool method_refused chain_invalid out_of_scope unbounded_scope unknown_cost cost_over_call_cap no_binding policy_denied needs_approval suspended docket_unavailable reservation_refused ledger_unavailable internal_error clearance_missing release_refused", " ") {
		refusals[reason] = true
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nativeload upstream|load ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "upstream":
		upstream(os.Args[2:])
	case "load":
		load(os.Args[2:])
	default:
		os.Exit(2)
	}
}

type upstreamState struct {
	mu         sync.Mutex
	results    map[string][]byte
	executions map[string]int
}

func upstream(args []string) {
	flags := flag.NewFlagSet("upstream", flag.ExitOnError)
	victim := flags.String("victim", "", "")
	noisy := flags.String("noisy", "", "")
	closeEach := flags.Bool("close", false, "")
	writeTimeout := flags.Duration("write-timeout", 30*time.Second, "")
	flags.Parse(args)
	state := &upstreamState{results: map[string][]byte{}, executions: map[string]int{}}
	for name, path := range map[string]string{"victim": *victim, "noisy": *noisy} {
		data, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		state.results[name] = data
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_take", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		taken := map[string]any{"executions": state.executions}
		state.executions = map[string]int{}
		state.mu.Unlock()
		json.NewEncoder(w).Encode(taken)
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if *closeEach {
			w.Header().Set("connection", "close")
		}
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(405)
			return
		case http.MethodDelete:
			w.WriteHeader(200)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		var body struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
				Arguments       struct {
					Ticket string `json:"ticket"`
				} `json:"arguments"`
			} `json:"params"`
		}
		json.Unmarshal(raw, &body)
		if len(body.ID) == 0 {
			w.WriteHeader(202)
			return
		}
		var result []byte
		ticket := ""
		switch body.Method {
		case "tools/call":
			ticket = body.Params.Arguments.Ticket
			prefix, _, _ := strings.Cut(ticket, "-")
			state.mu.Lock()
			state.executions[ticket]++
			result = state.results[prefix]
			state.mu.Unlock()
		case "initialize":
			version := body.Params.ProtocolVersion
			if version == "" {
				version = "2025-06-18"
			}
			result, _ = json.Marshal(map[string]any{
				"protocolVersion": version,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "tickets", "version": "1"},
			})
		case "tools/list":
			result = []byte(`{"tools":[{"name":"create_ticket","inputSchema":{"type":"object"}}]}`)
		default:
			result = []byte(`{}`)
		}
		var data bytes.Buffer
		data.WriteString(`{"jsonrpc":"2.0","id":`)
		data.Write(body.ID)
		data.WriteString(`,"result":`)
		data.Write(result)
		data.WriteString("}")
		w.Header().Set("content-type", "application/json")
		w.Header().Set("content-length", fmt.Sprint(data.Len()))
		w.WriteHeader(200)
		w.Write(data.Bytes())
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	fmt.Printf("PORT %d\n", listener.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: *writeTimeout, IdleTimeout: 10 * time.Minute}
	server.Serve(listener)
}

type client struct {
	url      string
	http     *http.Client
	modern   bool
	protocol string
	session  string
	nextID   int
}

func newClient(url string, protocol string) *client {
	transport := &http.Transport{
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
	}
	c := &client{url: url, http: &http.Client{Transport: transport, Timeout: 60 * time.Second}, nextID: 1}
	if protocol == modernProtocol {
		c.modern = true
		c.protocol = modernProtocol
	}
	return c
}

func (c *client) post(body []byte, extra map[string]string, trace *httptrace.ClientTrace) (*http.Response, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json, text/event-stream")
	if c.protocol != "" {
		req.Header.Set("mcp-protocol-version", c.protocol)
	}
	if c.session != "" {
		req.Header.Set("mcp-session-id", c.session)
	}
	for key, value := range extra {
		req.Header.Set(key, value)
	}
	if trace != nil {
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp, data, err
}

func message(resp *http.Response, data []byte) map[string]json.RawMessage {
	payload := data
	if strings.HasPrefix(resp.Header.Get("content-type"), "text/event-stream") {
		var lines []string
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 0, 1<<20), 8<<20)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				lines = append(lines, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
		payload = []byte(strings.Join(lines, "\n"))
	}
	var parsed map[string]json.RawMessage
	if json.Unmarshal(payload, &parsed) != nil {
		return nil
	}
	return parsed
}

func (c *client) setup() error {
	if !c.modern {
		if err := c.handshake(); err != nil {
			return err
		}
	}
	return c.listTools()
}

func (c *client) handshake() error {
	c.nextID++
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1000000 + c.nextID, "method": "initialize", "params": map[string]any{
		"protocolVersion": legacyProtocol, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "nativeload", "version": "1"},
	}})
	resp, data, err := c.post(body, nil, nil)
	if err != nil {
		return err
	}
	parsed := message(resp, data)
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if parsed == nil || json.Unmarshal(parsed["result"], &result) != nil {
		return fmt.Errorf("initialize: %d %.200s", resp.StatusCode, data)
	}
	c.protocol = result.ProtocolVersion
	c.session = resp.Header.Get("mcp-session-id")
	_, _, err = c.post([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), nil, nil)
	return err
}

func (c *client) listTools() error {
	params := map[string]any{}
	var extra map[string]string
	if c.modern {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    c.protocol,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "nativeload", "version": "1"},
		}
		extra = map[string]string{"mcp-method": "tools/list"}
	}
	c.nextID++
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1000000 + c.nextID, "method": "tools/list", "params": params})
	resp, _, err := c.post(body, extra, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("tools/list: %d", resp.StatusCode)
	}
	return nil
}

func label(resp *http.Response, data []byte) string {
	if resp.StatusCode != 200 {
		return fmt.Sprintf("unknown:http_%d", resp.StatusCode)
	}
	parsed := message(resp, data)
	if parsed == nil {
		return "unknown:no_result"
	}
	raw, ok := parsed["result"]
	if !ok {
		var failure struct {
			Code int `json:"code"`
		}
		if json.Unmarshal(parsed["error"], &failure) == nil {
			return fmt.Sprintf("unknown:jsonrpc_error_%d", failure.Code)
		}
		return "unknown:no_result"
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return "unknown:no_result"
	}
	if result.IsError && len(result.Content) == 1 && refusals[result.Content[0].Text] {
		return "refused:" + result.Content[0].Text
	}
	return "result"
}

func load(args []string) {
	flags := flag.NewFlagSet("load", flag.ExitOnError)
	planPath := flags.String("plan", "", "")
	outPath := flags.String("out", "", "")
	protocol := flags.String("protocol", legacyProtocol, "")
	flags.Parse(args)
	if *protocol != legacyProtocol && *protocol != modernProtocol {
		fmt.Fprintf(os.Stderr, "-protocol must be %s or %s, not %q\n", legacyProtocol, modernProtocol, *protocol)
		os.Exit(2)
	}
	raw, err := os.ReadFile(*planPath)
	if err != nil {
		panic(err)
	}
	var p plan
	if err := json.Unmarshal(raw, &p); err != nil {
		panic(err)
	}
	out := output{Calls: map[string][][3]any{}, Client: map[string][3]int64{}, Bytes: map[string]int{}, Exhausted: map[string]int{}, Failures: []string{}}
	var mu sync.Mutex
	total := 0
	for _, g := range p.Groups {
		total += len(g.Clients)
		out.Calls[g.Name] = [][3]any{}
	}
	var ready sync.WaitGroup
	ready.Add(total)
	start := make(chan time.Time)
	var done sync.WaitGroup
	for _, g := range p.Groups {
		for _, path := range g.Clients {
			done.Add(1)
			go func(g group, path string) {
				defer done.Done()
				fail := func(err error) {
					mu.Lock()
					out.Failures = append(out.Failures, err.Error())
					mu.Unlock()
				}
				c := newClient(p.URL, *protocol)
				file, err := os.Open(path)
				if err == nil {
					defer file.Close()
					err = c.setup()
				}
				ready.Done()
				deadline := <-start
				if err != nil {
					fail(err)
					return
				}
				requests := json.NewDecoder(bufio.NewReader(file))
				for time.Now().Before(deadline) {
					var r request
					if err := requests.Decode(&r); err == io.EOF {
						mu.Lock()
						out.Exhausted[g.Name]++
						mu.Unlock()
						return
					} else if err != nil {
						fail(fmt.Errorf("%s: %w", path, err))
						return
					}
					var written int64
					trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { written = time.Now().UnixNano() }}
					began := time.Now()
					resp, data, err := c.post([]byte(r.Body), r.Headers, trace)
					elapsed := time.Since(began)
					outcome := "unknown:transport"
					if err == nil {
						outcome = label(resp, data)
					}
					mu.Lock()
					out.Calls[g.Name] = append(out.Calls[g.Name], [3]any{r.Ticket, outcome, float64(elapsed) / 1e6})
					out.Client[r.Ticket] = [3]int64{began.UnixNano(), written, began.Add(elapsed).UnixNano()}
					out.Bytes[r.Ticket] = len(data)
					mu.Unlock()
					if g.Pause > 0 {
						time.Sleep(time.Duration(g.Pause * float64(time.Second)))
					}
				}
			}(g, path)
		}
	}
	ready.Wait()
	deadline := time.Now().Add(time.Duration(p.Seconds * float64(time.Second)))
	for i := 0; i < total; i++ {
		start <- deadline
	}
	done.Wait()
	encoded, _ := json.Marshal(out)
	if err := os.WriteFile(*outPath, encoded, 0o600); err != nil {
		panic(err)
	}
}
