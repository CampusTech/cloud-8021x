// Package fleet is a minimal client for looking up a host by certificate device identifier (serial or enrollment UUID).
// Distinguishes three outcomes the authorizer needs: found (enrolled host),
// not-found (nil host, nil error), and error (Fleet unreachable / 5xx / bad
// auth) — the last MUST propagate so the caller can fail closed.
package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Host struct {
	ID               int
	HardwareSerial   string
	UUID             string
	Platform         string
	Enrolled         bool
	EnrollmentStatus string
	Labels           []string
}

func (h *Host) HasLabel(name string) bool {
	for _, l := range h.Labels {
		if l == name {
			return true
		}
	}
	return false
}

type Client struct {
	base  string
	token string
	hc    *http.Client
}

func New(baseURL, token string, timeout time.Duration) *Client {
	return &Client{base: baseURL, token: token, hc: &http.Client{Timeout: timeout}}
}

type hostResponse struct {
	Host *struct {
		ID             int    `json:"id"`
		HardwareSerial string `json:"hardware_serial"`
		UUID           string `json:"uuid"`
		Platform       string `json:"platform"`
		Labels         []struct {
			Name string `json:"name"`
		} `json:"labels"`
		MDM struct {
			EnrollmentStatus string `json:"enrollment_status"`
		} `json:"mdm"`
	} `json:"host"`
}

// enrolledFromStatus reports whether Fleet's mdm.enrollment_status represents a
// genuinely-enrolled host. Fleet uses "On (manual)"/"On (automatic)" for
// enrolled, vs "Off"/"Pending"/empty for hosts it merely has a record for.
func enrolledFromStatus(s string) bool {
	return strings.HasPrefix(s, "On")
}

// LookupHostByIdentity returns (host, nil) for an exact serial/UUID match, (nil, nil) if no such
// host (404), or (nil, error) on any transport/non-2xx/parse failure.
func (c *Client) LookupHostByIdentity(ctx context.Context, identity string) (*Host, error) {
	if identity == "" {
		return nil, nil
	}
	// Fleet 5 removed GET /hosts/identifier/:identifier (410 Gone); GET /hosts/:id
	// now accepts a host ID, serial, UUID or hostname.
	hr, err := c.get(ctx, "/api/latest/fleet/hosts/"+url.PathEscape(identity))
	if err != nil || hr == nil || hr.Host == nil {
		return nil, err
	}
	if h := hr.match(identity); h != nil {
		return h, nil
	}
	// Fleet 5 tries an all-digit :id as a host ID before serials, so a numeric
	// serial can be shadowed by another host's ID. Resolve the exact serial
	// owner via search, then fetch it by its (unambiguous) host ID.
	if !allDigits(identity) {
		return nil, nil
	}
	// query is a substring match across several host fields, so page until the
	// exact serial turns up. Cap pages so a pathological query can't stall issuance.
	const perPage, maxPages = 100, 10
	for page := 0; page < maxPages; page++ {
		var sr struct {
			Hosts []struct {
				ID             int    `json:"id"`
				HardwareSerial string `json:"hardware_serial"`
			} `json:"hosts"`
		}
		q := url.Values{"query": {identity}, "per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)}}
		if err := c.getJSON(ctx, "/api/latest/fleet/hosts?"+q.Encode(), &sr); err != nil {
			return nil, err
		}
		for _, cand := range sr.Hosts {
			if cand.HardwareSerial != identity {
				continue
			}
			hr, err := c.get(ctx, fmt.Sprintf("/api/latest/fleet/hosts/%d", cand.ID))
			if err != nil || hr == nil || hr.Host == nil {
				return nil, err
			}
			return hr.match(identity), nil
		}
		if len(sr.Hosts) < perPage {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("fleet serial search for numeric identity exceeded %d pages", maxPages)
}

// match builds a Host only if the response is exactly the requested serial or
// enrollment UUID. Fleet's :id also accepts hostnames and host IDs, and neither
// may authorize issuance for someone else's serial/enrollment ID.
func (hr *hostResponse) match(identity string) *Host {
	r := hr.Host
	if r.HardwareSerial != identity && (r.UUID == "" || !strings.EqualFold(r.UUID, identity)) {
		return nil
	}
	h := &Host{
		ID:               r.ID,
		HardwareSerial:   r.HardwareSerial,
		UUID:             r.UUID,
		Platform:         r.Platform,
		EnrollmentStatus: r.MDM.EnrollmentStatus,
		Enrolled:         enrolledFromStatus(r.MDM.EnrollmentStatus),
	}
	for _, l := range r.Labels {
		h.Labels = append(h.Labels, l.Name)
	}
	return h
}

// get fetches a single host; (nil, nil) on 404.
func (c *Client) get(ctx context.Context, path string) (*hostResponse, error) {
	var hr hostResponse
	if err := c.getJSON(ctx, path, &hr); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &hr, nil
}

var errNotFound = errors.New("fleet: not found")

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return fmt.Errorf("fleet returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
