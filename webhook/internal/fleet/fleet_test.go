package fleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLookupHostByIdentity_Found(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/latest/fleet/hosts/SERIAL123" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"host":{"id":733,"hardware_serial":"SERIAL123","platform":"darwin","labels":[{"name":"All Hosts"},{"name":"test-pilots"}],"mdm":{"enrollment_status":"On (manual)"}}}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "test-token", 5*time.Second)
	h, err := c.LookupHostByIdentity(context.Background(), "SERIAL123")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !h.Enrolled {
		t.Fatal("expected enrolled")
	}
	if h.Platform != "darwin" {
		t.Fatalf("platform: %s", h.Platform)
	}
	if !h.HasLabel("test-pilots") {
		t.Fatal("expected test-pilots label")
	}
}

func TestLookupHostByIdentity_NotEnrolled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"host":{"id":733,"hardware_serial":"SERIAL123","platform":"windows","labels":[{"name":"All Hosts"}],"mdm":{"enrollment_status":"Off"}}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "test-token", 5*time.Second)
	h, err := c.LookupHostByIdentity(context.Background(), "SERIAL123")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if h == nil {
		t.Fatal("expected non-nil host for a present-but-unenrolled record")
	}
	if h.Enrolled {
		t.Fatal("expected Enrolled false for enrollment_status Off")
	}
}

func TestLookupHostByIdentity_PendingNotEnrolled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"host":{"id":733,"hardware_serial":"SERIAL123","platform":"windows","labels":[{"name":"All Hosts"}],"mdm":{"enrollment_status":"Pending"}}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "test-token", 5*time.Second)
	h, err := c.LookupHostByIdentity(context.Background(), "SERIAL123")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if h == nil {
		t.Fatal("expected non-nil host for a present-but-pending record")
	}
	if h.Enrolled {
		t.Fatal("expected Enrolled false for enrollment_status Pending")
	}
}

func TestLookupHostByIdentity_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := New(srv.URL, "test-token", 5*time.Second)
	h, err := c.LookupHostByIdentity(context.Background(), "NOPE")
	if err != nil {
		t.Fatalf("not-found should be a clean (nil host, nil err) signal, got err: %v", err)
	}
	if h != nil {
		t.Fatalf("expected nil host for not-found, got %#v", h)
	}
}

func TestLookupHostByIdentity_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := New(srv.URL, "test-token", 5*time.Second)
	_, err := c.LookupHostByIdentity(context.Background(), "X")
	if err == nil {
		t.Fatal("5xx must be an error so the caller fails closed")
	}
}

func TestLookupHostByIdentity_BYODAndExactMatch(t *testing.T) {
	const enrollment = "01234567-89ab-cdef-0123-456789abcdef"
	for _, tc := range []struct {
		name, identity, response string
		want                     bool
	}{
		{"byod enrollment", enrollment, `{"host":{"id":42,"uuid":"` + enrollment + `","hardware_serial":"","mdm":{"enrollment_status":"On (personal)"}}}`, true},
		{"uuid case", "01234567-89AB-CDEF-0123-456789ABCDEF", `{"host":{"id":42,"uuid":"` + enrollment + `","mdm":{"enrollment_status":"On (personal)"}}}`, true},
		{"hostname collision", "chosen-name", `{"host":{"id":42,"hostname":"chosen-name","uuid":"different","hardware_serial":"SERIAL","mdm":{"enrollment_status":"On (manual)"}}}`, false},
		{"wrong host", enrollment, `{"host":{"id":42,"uuid":"different","hardware_serial":"SERIAL","mdm":{"enrollment_status":"On (manual)"}}}`, false},
		// Fleet 5 resolves an all-digit :id as a host ID before trying serials.
		{"numeric identity resolves to another host id", "1234567890", `{"host":{"id":1234567890,"uuid":"different","hardware_serial":"OTHERSERIAL","mdm":{"enrollment_status":"On (automatic)"}}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/latest/fleet/hosts" && r.URL.Query().Get("query") == tc.identity {
					_, _ = w.Write([]byte(`{"hosts":[]}`)) // no host owns this numeric serial
					return
				}
				if r.URL.Path != "/api/latest/fleet/hosts/"+tc.identity {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				_, _ = w.Write([]byte(tc.response))
			}))
			defer srv.Close()
			host, err := New(srv.URL, "token", time.Second).LookupHostByIdentity(context.Background(), tc.identity)
			if err != nil {
				t.Fatal(err)
			}
			if (host != nil) != tc.want {
				t.Fatalf("got host %v, want found=%v", host, tc.want)
			}
		})
	}
}

// Fleet 5 removed GET /hosts/identifier/:identifier (410 Gone). Pin the client
// to the replacement so a regression shows up here, not as fail-closed denies.
func TestLookupHostByIdentity_Fleet5Path(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/latest/fleet/hosts/identifier/") {
			w.WriteHeader(http.StatusGone)
			return
		}
		if r.URL.Path != "/api/latest/fleet/hosts/SERIAL123" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"host":{"id":7,"hardware_serial":"SERIAL123","mdm":{"enrollment_status":"On (automatic)"}}}`))
	}))
	defer srv.Close()
	host, err := New(srv.URL, "token", time.Second).LookupHostByIdentity(context.Background(), "SERIAL123")
	if err != nil || host == nil || !host.Enrolled {
		t.Fatalf("got host=%v err=%v, want enrolled host", host, err)
	}
}

// A numeric serial shadowed by another host's ID must still resolve to its
// owner via the exact-serial search fallback.
func TestLookupHostByIdentity_NumericSerialShadowedByHostID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/latest/fleet/hosts/000433":
			_, _ = w.Write([]byte(`{"host":{"id":433,"hardware_serial":"OTHER","mdm":{"enrollment_status":"On (automatic)"}}}`))
		case r.URL.Path == "/api/latest/fleet/hosts" && r.URL.Query().Get("query") == "000433":
			_, _ = w.Write([]byte(`{"hosts":[{"id":9,"hardware_serial":"0004331"},{"id":12,"hardware_serial":"000433"}]}`))
		case r.URL.Path == "/api/latest/fleet/hosts/12":
			_, _ = w.Write([]byte(`{"host":{"id":12,"hardware_serial":"000433","mdm":{"enrollment_status":"On (automatic)"}}}`))
		default:
			t.Errorf("unexpected request: %s", r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	host, err := New(srv.URL, "token", time.Second).LookupHostByIdentity(context.Background(), "000433")
	if err != nil || host == nil || host.ID != 12 || !host.Enrolled {
		t.Fatalf("got host=%+v err=%v, want enrolled host 12", host, err)
	}
}

// The exact serial owner may sit past the first page of substring matches.
func TestLookupHostByIdentity_NumericSerialOnLaterPage(t *testing.T) {
	decoys := make([]string, 100)
	for i := range decoys {
		decoys[i] = fmt.Sprintf(`{"id":%d,"hardware_serial":"X433%d"}`, 1000+i, i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/latest/fleet/hosts/433":
			_, _ = w.Write([]byte(`{"host":{"id":433,"hardware_serial":"OTHER","mdm":{"enrollment_status":"On (automatic)"}}}`))
		case r.URL.Path == "/api/latest/fleet/hosts" && r.URL.Query().Get("page") == "0":
			_, _ = w.Write([]byte(`{"hosts":[` + strings.Join(decoys, ",") + `]}`))
		case r.URL.Path == "/api/latest/fleet/hosts" && r.URL.Query().Get("page") == "1":
			_, _ = w.Write([]byte(`{"hosts":[{"id":12,"hardware_serial":"433"}]}`))
		case r.URL.Path == "/api/latest/fleet/hosts/12":
			_, _ = w.Write([]byte(`{"host":{"id":12,"hardware_serial":"433","mdm":{"enrollment_status":"On (automatic)"}}}`))
		default:
			t.Errorf("unexpected request: %s", r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	host, err := New(srv.URL, "token", time.Second).LookupHostByIdentity(context.Background(), "433")
	if err != nil || host == nil || host.ID != 12 {
		t.Fatalf("got host=%+v err=%v, want host 12", host, err)
	}
}

// Hitting the page cap is an error so the caller fails closed and logs it.
func TestLookupHostByIdentity_NumericSerialSearchCapped(t *testing.T) {
	full := make([]string, 100)
	for i := range full {
		full[i] = fmt.Sprintf(`{"id":%d,"hardware_serial":"X433%d"}`, 1000+i, i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/latest/fleet/hosts/433" {
			_, _ = w.Write([]byte(`{"host":{"id":433,"hardware_serial":"OTHER"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"hosts":[` + strings.Join(full, ",") + `]}`))
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "token", time.Second).LookupHostByIdentity(context.Background(), "433"); err == nil {
		t.Fatal("expected error after page cap")
	}
}
