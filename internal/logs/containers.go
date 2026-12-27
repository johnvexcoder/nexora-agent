package logs

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	listEvery = 10 * time.Second
	// firstRunTail is what each running container sends from its past.
	firstRunTail = 200
	// maxFollowed bounds open connections to the engine.
	maxFollowed = 200
	// optOutLabel on a container keeps its logs on the host.
	optOutLabel = "nexora.logs"
	apiTimeout  = 10 * time.Second
)

// errNoLogs means the container's log driver can't be read back.
var errNoLogs = errors.New("log driver can't be read")

// containers follows container logs over the Docker API, which Podman's
// compatibility socket also speaks.
type containers struct {
	s      *Shipper
	client *http.Client
	since  time.Time // when the agent started following

	mu       sync.Mutex
	followed map[string]bool
	// finished holds stopped containers whose last lines were read.
	finished map[string]bool
	// unreadable holds containers without a readable log, until when they
	// are left alone.
	unreadable map[string]time.Time
	wg         sync.WaitGroup
}

type containerInfo struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	State   string            `json:"State"`
	Created int64             `json:"Created"`
	Labels  map[string]string `json:"Labels"`
}

func newContainers(s *Shipper) *containers {
	socket := s.cfg.DockerSocket
	return &containers{
		s: s, since: s.now(), followed: map[string]bool{}, finished: map[string]bool{}, unreadable: map[string]time.Time{},
		// No overall timeout: following a log is one endless response
		client: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: apiTimeout,
		}},
	}
}

func (c *containers) run(ctx context.Context) {
	t := time.NewTicker(listEvery)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
			c.refresh(ctx)
		}
	}
	c.wg.Wait()
}

// refresh lists the containers and starts following the new ones.
func (c *containers) refresh(ctx context.Context) {
	list, err := c.list(ctx)
	if ctx.Err() != nil {
		return
	}
	status, detail := containersStatus(err, c.s.cfg.DockerSocket)
	c.s.setStatus("containers", status, detail)
	if err != nil {
		return
	}

	now := c.s.now()
	exists := make(map[string]bool, len(list))
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, info := range list {
		exists[info.ID] = true
		running := info.State == "running"
		if running {
			delete(c.finished, info.ID)
		}
		if c.finished[info.ID] || now.Before(c.unreadable[info.ID]) || c.followed[info.ID] || len(c.followed) >= maxFollowed {
			continue
		}
		stream := streamOf(info)
		if strings.EqualFold(info.Labels[optOutLabel], "false") || c.s.excluded(stream.Container) {
			continue
		}
		if _, seen := c.s.pos.container(info.ID); !running && !seen && !time.Unix(info.Created, 0).After(c.since) {
			continue // stopped long before anyone asked for its logs
		}
		c.followed[info.ID] = true
		c.wg.Add(1)
		go c.follow(ctx, info.ID, stream, running)
	}
	for id := range c.finished {
		if !exists[id] {
			delete(c.finished, id)
		}
	}
	for id := range c.unreadable {
		if !exists[id] {
			delete(c.unreadable, id)
		}
	}
	c.s.pos.keepContainers(func(id string) bool { return exists[id] || c.followed[id] })
}

func containersStatus(err error, socket string) (status, detail string) {
	switch {
	case err == nil:
		return StatusOK, ""
	case errors.Is(err, os.ErrPermission):
		return StatusDenied, "no access to " + socket + "; use the docker.conf drop-in"
	case errors.Is(err, os.ErrNotExist):
		return StatusUnavailable, "no container engine at " + socket
	}
	return StatusError, err.Error()
}

func streamOf(info containerInfo) Stream {
	name := info.ID
	if len(name) > 12 {
		name = name[:12]
	}
	if len(info.Names) > 0 {
		name = strings.TrimPrefix(info.Names[0], "/")
	}
	return Stream{
		Source: SourceContainer, Container: name, Image: info.Image,
		Project: info.Labels["com.docker.compose.project"], Service: info.Labels["com.docker.compose.service"],
	}
}

// follow reads one container's log until it stops. The next refresh picks it
// up again if it restarted.
func (c *containers) follow(ctx context.Context, id string, stream Stream, running bool) {
	defer c.wg.Done()
	err := c.read(ctx, id, stream, running)
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.followed, id)
	switch {
	case errors.Is(err, errNoLogs):
		c.unreadable[id] = c.s.now().Add(30 * time.Minute)
		c.s.log.Info(fmt.Sprintf("Container %s: %s, its logs are not shipped", stream.Container, err), "module", "logs")
	case err != nil && ctx.Err() == nil:
		c.s.log.Debug(fmt.Sprintf("log stream of %s ended: %s", stream.Container, err), "module", "logs")
	case !running:
		c.finished[id] = true // until it runs again
	}
}

func (c *containers) read(ctx context.Context, id string, stream Stream, running bool) error {
	var in struct {
		Config struct {
			Tty bool `json:"Tty"`
		} `json:"Config"`
	}
	if err := c.get(ctx, "/containers/"+url.PathEscape(id)+"/json", &in); err != nil {
		return err
	}

	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"}}
	if running {
		q.Set("follow", "1")
	}
	last, seen := c.s.pos.container(id)
	if oldest := c.s.now().Add(-MaxBackfill); seen && last.Before(oldest) {
		last = oldest
	}
	if seen {
		q.Set("since", fmt.Sprintf("%d.%09d", last.Unix(), last.Nanosecond()))
	} else {
		q.Set("tail", strconv.Itoa(firstRunTail))
	}

	resp, err := c.do(ctx, "/containers/"+url.PathEscape(id)+"/logs?"+q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if strings.Contains(string(b), "does not support reading") {
			return errNoLogs
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	line := func(b []byte) bool {
		at, msg, ok := splitTimestamp(b)
		if !ok || seen && !at.After(last) {
			return true
		}
		return c.s.emit(ctx, Entry{Stream: stream, Time: at, Level: DetectLevel(msg, 6), Message: msg, pos: position{containerID: id}})
	}
	if in.Config.Tty {
		return eachLine(resp.Body, line)
	}
	return demux(resp.Body, line)
}

// splitTimestamp cuts the RFC 3339 time the engine puts before each line.
func splitTimestamp(b []byte) (time.Time, string, bool) {
	stamp, msg, ok := strings.Cut(string(b), " ")
	if !ok {
		stamp, msg = strings.TrimRight(string(b), "\r\n"), ""
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	return at, msg, err == nil
}

func eachLine(r io.Reader, line func([]byte) bool) error {
	br := bufio.NewReaderSize(r, 16<<10)
	var buf []byte
	for {
		var err error
		buf, _, err = readLine(br, buf[:0], maxRecordBytes)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(buf) > 0 && !line(buf) {
			return nil
		}
	}
}

// demux splits the engine's framing: an 8-byte header (stream, 3 zero bytes,
// big-endian length) before each chunk. Stdout and stderr interleave, and a
// line may span chunks, so each has its own buffer.
func demux(r io.Reader, line func([]byte) bool) error {
	br := bufio.NewReaderSize(r, 16<<10)
	var pending [3][]byte
	var head [8]byte
	for {
		if _, err := io.ReadFull(br, head[:]); err != nil {
			for _, rest := range pending {
				if len(rest) > 0 {
					line(rest)
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if head[0] > 2 || head[1] != 0 || head[2] != 0 || head[3] != 0 {
			return errors.New("unexpected log framing")
		}
		buf := &pending[head[0]]
		left := int64(binary.BigEndian.Uint32(head[4:]))
		for left > 0 {
			chunk := make([]byte, min(left, 16<<10))
			if _, err := io.ReadFull(br, chunk); err != nil {
				return err
			}
			left -= int64(len(chunk))
			for len(chunk) > 0 {
				part, rest, end := bytesCut(chunk)
				if len(*buf)+len(part) <= maxRecordBytes {
					*buf = append(*buf, part...)
				}
				chunk = rest
				if end {
					if len(*buf) > 0 && !line(*buf) {
						return nil
					}
					*buf = (*buf)[:0]
				}
			}
		}
	}
}

func bytesCut(b []byte) (part, rest []byte, end bool) {
	for i, c := range b {
		if c == '\n' {
			return b[:i], b[i+1:], true
		}
	}
	return b, nil, false
}

func (c *containers) list(ctx context.Context) ([]containerInfo, error) {
	var out []containerInfo
	err := c.get(ctx, "/containers/json?all=1", &out)
	return out, err
}

func (c *containers) get(ctx context.Context, path string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	resp, err := c.do(ctx, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("container engine %s: HTTP %d", strings.SplitN(path, "?", 2)[0], resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(into)
}

func (c *containers) do(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, err
	}
	return c.client.Do(req)
}
