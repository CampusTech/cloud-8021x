// Package fleet is a minimal client for looking up a host by certificate device identifier (serial or enrollment UUID).
// Distinguishes three outcomes the authorizer needs: found (enrolled host),
// not-found (nil host, nil error), and error (Fleet unreachable / 5xx / bad
// auth) — the last MUST propagate so the caller can fail closed.
package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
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
	// Fleet 5 removed GET /hosts/identifier/:identifier (410 Gone); GET /hosts/:id
	// now accepts a host ID, serial, UUID or hostname. An all-digit identity is
	// tried as a host ID first, so the exact serial/UUID check below is what
	// keeps a numeric identity from authorizing a different host.
	u := fmt.Sprintf("%s/api/latest/fleet/hosts/%s", c.base, url.PathEscape(identity))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, fmt.Errorf("fleet returned status %d", resp.StatusCode)
	}
	var hr hostResponse
	if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
		return nil, err
	}
	if hr.Host == nil {
		return nil, nil
	}
	h := &Host{
		ID:               hr.Host.ID,
		HardwareSerial:   hr.Host.HardwareSerial,
		UUID:             hr.Host.UUID,
		Platform:         hr.Host.Platform,
		EnrollmentStatus: hr.Host.MDM.EnrollmentStatus,
		Enrolled:         enrolledFromStatus(hr.Host.MDM.EnrollmentStatus),
	}
	// Fleet's identifier endpoint also accepts hostnames. A mutable hostname
	// must never authorize issuance for someone else's serial/enrollment ID.
	if identity == "" || (h.HardwareSerial != identity &&
		(h.UUID == "" || !strings.EqualFold(h.UUID, identity))) {
		return nil, nil
	}
	for _, l := range hr.Host.Labels {
		h.Labels = append(h.Labels, l.Name)
	}
	return h, nil
}
