# -----------------------------------------------------------------------------
# Datadog — Smallstep step-ca dashboard + monitors
#
# Gated on BOTH enable_smallstep_ca (the CA exists) and datadog_app_key (TF can
# manage Datadog). Metrics come from step-ca's native Prometheus endpoint
# (metricsAddress in ca.json, namespace step_ca) scraped via the agent's
# OpenMetrics check (namespace "smallstep" — see scripts/startup.sh), plus the
# custom DogStatsD gauges (smallstep.cert.days_until_expiry,
# smallstep.scep.decrypter_ready) and the file-tailed logs (source:stepca,
# service:smallstep-ca) parsed by the pipeline at the bottom of this file.
#
# OpenMetrics maps counters to "<name>.count"; gauges keep their name.
#
# TWO CA instances feed this dashboard, both tagged service:smallstep-ca with a
# distinguishing ca_instance tag: the EC CA (ACME + SCEP, :8443/:9090,
# ca_instance:ec) and the RSA SCEP CA (Windows + non-ADE Mac, :8444/:9091,
# ca_instance:rsa). Metric names are shared, so widgets aggregate both by
# default; the $ca_instance template variable isolates one.
# -----------------------------------------------------------------------------

locals {
  smallstep_datadog_enabled = local.datadog_enabled && var.enable_smallstep_ca

  # Tag selector limiting all queries to this project's two CA hosts.
  stepca_hosts = "{service:smallstep-ca}"

  smallstep_dashboard_json = {
    title       = "Smallstep step-ca (Wi-Fi CA)"
    description = "Self-hosted step-ca: issuance by provisioner (ACME/SCEP), KMS, health, cert expiry, and logs."
    layout_type = "ordered"
    template_variables = [
      {
        name   = "host"
        prefix = "host"
        available_values = [
          google_compute_instance.radius.name,
          google_compute_instance.radius_secondary.name
        ]
        defaults = ["*"]
      },
      {
        # Break the two CA instances apart: EC (ACME + SCEP, :8443/:9090) vs RSA
        # (SCEP-only, :8444/:9091). Both carry service:smallstep-ca, so the
        # issuance/KMS/expiry widgets aggregate both by default ($ca_instance=*);
        # select ec or rsa to isolate one.
        name             = "ca_instance"
        prefix           = "ca_instance"
        available_values = ["ec", "rsa"]
        defaults         = ["*"]
      }
    ]
    widgets = [
      # -----------------------------------------------------------------------
      # Overview
      # -----------------------------------------------------------------------
      {
        definition = {
          title       = "Overview"
          type        = "group"
          layout_type = "ordered"
          widgets = [
            {
              definition = {
                title    = "EC CA Health (/health)"
                type     = "check_status"
                check    = "http.can_connect"
                grouping = "cluster"
                tags     = ["instance:stepca-health"]
              }
            },
            {
              definition = {
                title    = "RSA CA Health (/health)"
                type     = "check_status"
                check    = "http.can_connect"
                grouping = "cluster"
                tags     = ["instance:stepca-rsa-health"]
              }
            },
            {
              definition = {
                title    = "step-ca Process Up"
                type     = "check_status"
                check    = "process.up"
                grouping = "cluster"
                tags     = ["process:step-ca"]
              }
            },
            {
              definition = {
                title     = "SCEP Decrypter Ready"
                type      = "query_value"
                autoscale = false
                precision = 0
                requests = [
                  {
                    queries = [
                      { data_source = "metrics", name = "a", query = "min:smallstep.scep.decrypter_ready{$host,$ca_instance}", aggregator = "last" }
                    ]
                    response_format = "scalar"
                    formulas        = [{ formula = "a" }]
                    conditional_formats = [
                      { comparator = "<", value = 1, palette = "white_on_red" },
                      { comparator = ">=", value = 1, palette = "white_on_green" }
                    ]
                  }
                ]
              }
            },
            {
              definition = {
                title       = "CA Uptime (days)"
                type        = "query_value"
                autoscale   = false
                precision   = 1
                custom_unit = "days"
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "max:smallstep.uptime{$host,$ca_instance}", aggregator = "last" }]
                    response_format = "scalar"
                    formulas        = [{ formula = "a / 86400" }]
                  }
                ]
              }
            },
            {
              definition = {
                title     = "Certs Signed / min (all provisioners)"
                type      = "query_value"
                autoscale = true
                precision = 1
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "sum:smallstep.x509.signed.count{$host,$ca_instance}.as_rate()", aggregator = "avg" }]
                    response_format = "scalar"
                    formulas        = [{ formula = "a * 60" }]
                  }
                ]
              }
            }
          ]
        }
      },

      # -----------------------------------------------------------------------
      # Issuance by provisioner (ACME vs SCEP)
      # -----------------------------------------------------------------------
      {
        definition = {
          # EC (ACME wifi-acme + SCEP wifi-scep) and RSA (SCEP wifi-scep only)
          # are combined here; filter with $ca_instance or read the
          # by {ca_instance} breakdown on the signed-by-provisioner widgets.
          title       = "Issuance"
          type        = "group"
          layout_type = "ordered"
          widgets = [
            {
              definition = {
                title       = "Certificates Signed by Provisioner"
                type        = "timeseries"
                show_legend = true
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "sum:smallstep.x509.signed.count{$host,$ca_instance} by {provisioner,ca_instance}.as_rate()" }]
                    response_format = "timeseries"
                    display_type    = "bars"
                    formulas        = [{ formula = "a", alias = "signed" }]
                  }
                ]
              }
            },
            {
              definition = {
                # Was "Renewed + Rekeyed by Provisioner", built on
                # smallstep.provisioner.renewed / .rekeyed. Neither metric
                # exists — step-ca has no renewed/rekeyed counter in this
                # build — so the widget was blank from the day it shipped. The
                # signal the x509 counters DO carry is the success label: a
                # rising success:false series is issuance failing at the CA,
                # which the signed-rate widget above cannot show.
                title       = "Issuance Outcome by Provisioner"
                type        = "timeseries"
                show_legend = true
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "sum:smallstep.x509.signed.count{$host,$ca_instance} by {provisioner,success}.as_rate()" }]
                    response_format = "timeseries"
                    display_type    = "line"
                    style           = { palette = "cool" }
                    formulas        = [{ formula = "a" }]
                  }
                ]
              }
            },
            {
              definition = {
                title = "Total Signed by Provisioner (window)"
                type  = "toplist"
                requests = [
                  {
                    queries = [
                      { data_source = "metrics", name = "a", query = "sum:smallstep.x509.signed.count{$host,$ca_instance} by {provisioner,ca_instance}.as_count()", aggregator = "sum" }
                    ]
                    response_format = "scalar"
                    formulas        = [{ formula = "a" }]
                  }
                ]
              }
            }
          ]
        }
      },

      # -----------------------------------------------------------------------
      # ACME authorizing webhook + KMS
      # -----------------------------------------------------------------------
      {
        definition = {
          title       = "Webhook & KMS"
          type        = "group"
          layout_type = "ordered"
          widgets = [
            {
              definition = {
                title       = "ACME Authorizing Webhook Calls"
                type        = "timeseries"
                show_legend = true
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "sum:smallstep.x509.webhook_authorized.count{$host,$ca_instance} by {provisioner}.as_rate()" }]
                    response_format = "timeseries"
                    display_type    = "bars"
                    formulas        = [{ formula = "a", alias = "authorized" }]
                  }
                ]
              }
            },
            {
              definition = {
                title       = "KMS Signatures vs Errors"
                type        = "timeseries"
                show_legend = true
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "sum:smallstep.kms.signed.count{$host,$ca_instance}.as_rate()" }]
                    response_format = "timeseries"
                    display_type    = "line"
                    style           = { palette = "green" }
                    formulas        = [{ formula = "a", alias = "signed" }]
                  },
                  {
                    queries         = [{ data_source = "metrics", name = "b", query = "sum:smallstep.kms.errors.count{$host,$ca_instance}.as_rate()" }]
                    response_format = "timeseries"
                    display_type    = "bars"
                    style           = { palette = "red" }
                    formulas        = [{ formula = "b", alias = "errors" }]
                  }
                ]
              }
            }
          ]
        }
      },

      # -----------------------------------------------------------------------
      # Certificate expiry
      # -----------------------------------------------------------------------
      {
        definition = {
          # Both CA instances emit smallstep.cert.days_until_expiry; EC and RSA
          # are combined (min across both) unless $ca_instance is set. The trend
          # widget breaks them out by {cert,ca_instance}.
          title       = "Certificate Expiry"
          type        = "group"
          layout_type = "ordered"
          widgets = [
            {
              definition = {
                title       = "Intermediate CA — days until expiry"
                type        = "query_value"
                autoscale   = false
                precision   = 0
                custom_unit = "days"
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "min:smallstep.cert.days_until_expiry{cert:intermediate,$host,$ca_instance}", aggregator = "last" }]
                    response_format = "scalar"
                    formulas        = [{ formula = "a" }]
                    conditional_formats = [
                      { comparator = "<", value = 30, palette = "white_on_red" },
                      { comparator = "<", value = 90, palette = "white_on_yellow" },
                      { comparator = ">=", value = 90, palette = "white_on_green" }
                    ]
                  }
                ]
              }
            },
            {
              definition = {
                title       = "SCEP Decrypter — days until expiry"
                type        = "query_value"
                autoscale   = false
                precision   = 0
                custom_unit = "days"
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "min:smallstep.cert.days_until_expiry{cert:decrypter,$host,$ca_instance}", aggregator = "last" }]
                    response_format = "scalar"
                    formulas        = [{ formula = "a" }]
                    conditional_formats = [
                      { comparator = "<", value = 30, palette = "white_on_red" },
                      { comparator = "<", value = 90, palette = "white_on_yellow" },
                      { comparator = ">=", value = 90, palette = "white_on_green" }
                    ]
                  }
                ]
              }
            },
            {
              definition = {
                title       = "Cert expiry trend"
                type        = "timeseries"
                show_legend = true
                requests = [
                  {
                    queries         = [{ data_source = "metrics", name = "a", query = "min:smallstep.cert.days_until_expiry{$host,$ca_instance} by {cert,ca_instance}" }]
                    response_format = "timeseries"
                    display_type    = "line"
                    formulas        = [{ formula = "a" }]
                  }
                ]
              }
            }
          ]
        }
      },

      # -----------------------------------------------------------------------
      # Logs
      # -----------------------------------------------------------------------
      {
        definition = {
          title       = "Logs"
          type        = "group"
          layout_type = "ordered"
          widgets = [
            {
              definition = {
                title           = "step-ca request log"
                type            = "log_stream"
                indexes         = ["*"]
                query           = "service:smallstep-ca $host"
                columns         = ["@timestamp", "host", "@status", "@method", "@path", "@request-id"]
                sort            = { column = "@timestamp", order = "desc" }
                message_display = "inline"
              }
            },
            {
              definition = {
                title           = "Errors / warnings"
                type            = "log_stream"
                indexes         = ["*"]
                query           = "service:smallstep-ca $host (status:error OR status:warn OR @level:error OR @level:warn)"
                columns         = ["@timestamp", "host", "@level", "@msg", "@error"]
                sort            = { column = "@timestamp", order = "desc" }
                message_display = "expanded-md"
              }
            }
          ]
        }
      }
    ]
  }
}

resource "datadog_dashboard_json" "smallstep" {
  count     = local.smallstep_datadog_enabled ? 1 : 0
  dashboard = jsonencode(local.smallstep_dashboard_json)
}

# -----------------------------------------------------------------------------
# Monitors (alerting)
#
# No monitors existed before this; these are the first. The notification handle
# (var.datadog_monitor_notify) is appended to each message — empty is fine, the
# monitor still triggers and shows in the Datadog UI, it just isn't routed.
# -----------------------------------------------------------------------------

locals {
  dd_notify = var.datadog_monitor_notify != "" ? "\n\n${var.datadog_monitor_notify}" : ""
}

# step-ca /health unreachable (the CA is down on a node).
resource "datadog_monitor" "stepca_health" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep step-ca /health failing"
  type    = "service check"
  query   = "\"http.can_connect\".over(\"instance:stepca-health\").by(\"host\").last(3).count_by_status()"
  message = "step-ca /health is failing on {{host.name}} — the Wi-Fi CA is unreachable on this node. EAP-TLS issuance (ACME + SCEP) may be degraded; check `systemctl status step-ca`.${local.dd_notify}"
  monitor_thresholds {
    critical = 2
    warning  = 1
    ok       = 1
  }
  notify_no_data    = true
  no_data_timeframe = 10
  tags              = ["service:smallstep-ca", "ca_instance:ec", "managed-by:terraform"]
}

# RSA step-ca /health unreachable (the RSA SCEP CA is down on a node). Mirrors
# stepca_health but keys on the :8444 /health check (instance:stepca-rsa-health).
resource "datadog_monitor" "stepca_rsa_health" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep step-ca-rsa /health failing"
  type    = "service check"
  query   = "\"http.can_connect\".over(\"instance:stepca-rsa-health\").by(\"host\").last(3).count_by_status()"
  message = "step-ca-rsa /health is failing on {{host.name}} — the RSA SCEP CA (Windows + non-ADE Mac Wi-Fi certs) is unreachable on this node. SCEP issuance may be degraded; check `systemctl status step-ca-rsa`.${local.dd_notify}"
  monitor_thresholds {
    critical = 2
    warning  = 1
    ok       = 1
  }
  notify_no_data    = true
  no_data_timeframe = 10
  tags              = ["service:smallstep-ca", "ca_instance:rsa", "managed-by:terraform"]
}

# step-ca process gone.
resource "datadog_monitor" "stepca_process" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep step-ca process down"
  type    = "service check"
  query   = "\"process.up\".over(\"process:step-ca\").by(\"host\").last(3).count_by_status()"
  message = "The step-ca process is not running on {{host.name}}. Restart with `systemctl restart step-ca`.${local.dd_notify}"
  monitor_thresholds {
    critical = 2
    warning  = 1
    ok       = 1
  }
  notify_no_data    = true
  no_data_timeframe = 10
  tags              = ["service:smallstep-ca", "managed-by:terraform"]
}

# SCEP decrypter degraded — the exact failure mode that broke Windows SCEP:
# step-ca came up but the decrypter didn't initialize, so every PKIOperation
# 500s. Caught by the smallstep.scep.decrypter_ready gauge.
resource "datadog_monitor" "stepca_decrypter" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep SCEP decrypter not initialized"
  type    = "metric alert"
  query   = "min(last_10m):min:smallstep.scep.decrypter_ready{service:smallstep-ca} by {host} < 1"
  message = "step-ca on {{host.name}} is running but its SCEP decrypter failed to initialize — every Windows SCEP PKIOperation will return HTTP 500 and no Wi-Fi certs will issue. Restart step-ca (the ExecStartPost probe should self-heal a transient KMS blip); if it persists, verify the decrypterKeyPEM/decrypterCertificate pair.${local.dd_notify}"
  monitor_thresholds {
    critical = 1
  }
  notify_no_data = false
  tags           = ["service:smallstep-ca", "managed-by:terraform"]
}

# Certificate expiry — intermediate or SCEP decrypter nearing end of life.
resource "datadog_monitor" "stepca_cert_expiry" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep CA certificate nearing expiry"
  type    = "metric alert"
  query   = "min(last_1h):min:smallstep.cert.days_until_expiry{service:smallstep-ca} by {host,cert} < 14"
  message = "The {{cert.name}} certificate on {{host.name}} is nearing expiry (warning <30 days, critical <14 days). Re-issue it (intermediate is KMS-backed; the SCEP decrypter is the shared software RSA key) before EAP-TLS breaks.${local.dd_notify}"
  monitor_thresholds {
    critical = 14
    warning  = 30
  }
  notify_no_data = false
  tags           = ["service:smallstep-ca", "managed-by:terraform"]
}

# KMS errors — the HSM signing path is failing.
resource "datadog_monitor" "stepca_kms_errors" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep CA KMS errors"
  type    = "metric alert"
  query   = "sum(last_15m):sum:smallstep.kms.errors.count{service:smallstep-ca}.as_count() > 5"
  message = "step-ca is hitting Cloud KMS errors (>5 in 15m) — the HSM-backed signing key may be unavailable or rate-limited, which blocks all certificate issuance.${local.dd_notify}"
  monitor_thresholds {
    critical = 5
    warning  = 1
  }
  notify_no_data = false
  tags           = ["service:smallstep-ca", "managed-by:terraform"]
}

# Authorizing webhook denying issuance. The webhook fails closed on any Fleet
# lookup error, and step-ca returns that deny to devices as an HTTP 500 on
# finalize, so the only other symptom is "Campus Wi-Fi profile failed" in
# Fleet. That is how the Fleet 5 /hosts/identifier removal (2026-12-08) went
# unnoticed for a day. Baseline is ~5 denies/month (worst hour: 4); that outage
# ran 10-20/hour. Grouped by provisioner, not host: the LB spreads one device's
# retries across both nodes.
resource "datadog_monitor" "stepca_webhook_denies" {
  count   = local.smallstep_datadog_enabled ? 1 : 0
  name    = "Smallstep webhook denying certificate issuance"
  type    = "query alert"
  query   = "sum(last_2h):sum:smallstep.x509.webhook_authorized.count{service:smallstep-ca,success:false} by {provisioner}.as_count() > 10"
  message = "The ACME/SCEP authorizing webhook denied >10 {{provisioner.name}} certificate requests in 2h (warning >5). Devices see this as HTTP 500 and the Wi-Fi certificate profile fails to install in the MDM. Check why on the RADIUS VMs: `sudo journalctl -u acme-authz-webhook | grep deny`. `fleet lookup failed (fail-closed)` means the Fleet API call is broken (token, outage, or a removed endpoint); `not an enrolled Fleet host` means real unenrolled devices.${local.dd_notify}"
  monitor_thresholds {
    critical = 10
    warning  = 5
  }
  notify_no_data      = false
  require_full_window = false
  tags                = ["service:smallstep-ca", "managed-by:terraform"]
}

# -----------------------------------------------------------------------------
# RADIUS monitors (the FreeRADIUS dashboard had none either)
# -----------------------------------------------------------------------------

# Both RADIUS servers down = total Wi-Fi auth outage.
resource "datadog_monitor" "radius_down" {
  count   = local.datadog_enabled ? 1 : 0
  name    = "FreeRADIUS down (no server reporting up)"
  type    = "metric alert"
  query   = "max(last_5m):max:freeradius.up{*} + max:freeradius.freeradius_up{*} < 1"
  message = "No FreeRADIUS server is reporting healthy — 802.1X Wi-Fi authentication is down network-wide. Check ${google_compute_instance.radius.name} and ${google_compute_instance.radius_secondary.name}.${local.dd_notify}"
  monitor_thresholds {
    critical = 1
  }
  notify_no_data    = true
  no_data_timeframe = 15
  tags              = ["service:radius", "managed-by:terraform"]
}

# Sustained zero accepts often means a broken auth path.
#
# This is a LOG monitor, not a metric monitor. FreeRADIUS's own statistics
# counter freeradius_total_access_accepts stays 0 under EAP-TLS even while auth
# succeeds — the status server increments total_access_REQUESTS (e.g. 50) but
# never total_access_accepts/rejects for EAP (confirmed via radclient straight to
# the status server: Requests=50, Accepts=0, Rejects=0). So the OpenMetrics gauge
# is useless for "are accepts happening" and a metric monitor on it would
# false-alarm forever. The radius-auth JSON log is the source of truth (one line
# per Access-Accept), already shipped to Datadog — alert on the absence of those
# log events instead.
#
# WINDOW = 4h (not 30m). PMK caching (PMKCacheTTL 12h in the Wi-Fi profiles)
# means established clients don't re-run full EAP-TLS for hours, so genuine quiet
# stretches with 0 full-auths are normal off-peak — 24h of accept volume showed
# multi-hour overnight gaps with 0 accepts. A short window false-alarms nightly;
# 4h is wide enough to ride over normal quiet but still catches a real sustained
# outage. `radius_down` (process-up) is the fast/primary outage signal; this is
# the slower "auth path silently broken but the daemon is up" backstop.
resource "datadog_monitor" "radius_no_accepts" {
  count   = local.datadog_enabled ? 1 : 0
  name    = "FreeRADIUS no Access-Accepts"
  type    = "log alert"
  query   = "logs(\"service:radius-auth @event:Access-Accept\").index(\"*\").rollup(\"count\").last(\"4h\") <= 0"
  message = "FreeRADIUS has logged zero Access-Accept events in the last 4 hours. During business hours this points to a broken auth path (cert trust, RADIUS config) with the daemon still up; overnight it can be normal (PMK caching means few full re-auths). Cross-check `radius_down`. (Source: the radius-auth log, NOT freeradius.total_access_accepts — that counter is always 0 under EAP-TLS.)${local.dd_notify}"
  monitor_thresholds {
    critical = 0
  }
  notify_no_data = false
  tags           = ["service:radius", "managed-by:terraform"]
}

# RADIUS server-certificate expiry — the backstop for radius-cert-renew.timer.
#
# This is the monitor that would have caught the 2026-09-02 outage. The
# Smallstep-issued server cert is minted for 90 days and, before the renewal
# timer existed, only at boot; it expired while both nodes were up and every
# device started aborting the handshake with "certificate unknown". Nothing
# alerted, because an expired SERVER cert produces no server-side failure —
# freeradius stays up and healthy, so radius_down never fires, and the client
# is the party doing the rejecting.
#
# Only meaningful when RADIUS presents a Smallstep-chained cert; under
# radius_trust_mode = "okta" the legacy self-signed cert is used and
# radius-cert-renew.sh (which emits this gauge) is never installed.
#
# Thresholds sit BELOW the renewal threshold on purpose: radius-cert-renew.sh
# re-mints at 30 days remaining, so a reading under 25 means renewal itself is
# broken, not that expiry is merely approaching.
#
# notify_no_data is the more important half. The gauge is emitted on every run
# of the renew script INCLUDING no-ops, so a silent gauge means the timer has
# stopped firing — which is precisely the failure mode that caused the outage.
#
# Detection latency is the whole point of this half, so the windows are sized
# to keep it short. The two settings COMPOUND: the query window keeps returning
# the last point for its full width after emission stops, and only then does
# no_data_timeframe start counting. An hourly gauge with last_4h + 720 (12h)
# surfaces a stalled timer in roughly half a day. (A daily gauge cannot do
# better than days here, which is why the timer is hourly.) The 4h window still
# tolerates a few consecutive missed runs before crying no-data.
resource "datadog_monitor" "radius_server_cert_expiry" {
  count   = local.smallstep_datadog_enabled && var.radius_trust_mode != "okta" ? 1 : 0
  name    = "FreeRADIUS server certificate nearing expiry"
  type    = "metric alert"
  query   = "min(last_4h):min:radius.server_cert.days_until_expiry{service:freeradius} by {host} < 14"
  message = "The RADIUS EAP-TLS server certificate on {{host.name}} is at {{value}} days remaining (warning <25, critical <14). radius-cert-renew.timer should have re-minted it at 30 days — this firing means renewal is broken. An EXPIRED server cert is a total Wi-Fi outage that FreeRADIUS reports only as `eap_tls: (TLS) Alert read:fatal:certificate unknown`, with the daemon still healthy. Fix now: `sudo /usr/local/bin/radius-cert-renew.sh` on the affected node, then check `journalctl -u radius-cert-renew.service`. NO DATA on this monitor is equally serious — it means the renewal timer has stopped emitting entirely.${local.dd_notify}"
  monitor_thresholds {
    critical = 14
    warning  = 25
  }
  notify_no_data    = true
  no_data_timeframe = 720

  # The gauge lands once an hour, so the default require_full_window (true)
  # would hold evaluation waiting for a densely-populated 4-hour window that
  # a once-hourly emission never fills.
  require_full_window = false

  tags = ["service:radius", "managed-by:terraform"]
}

# -----------------------------------------------------------------------------
# Client-certificate expiry — the device-side mirror of the monitor above.
#
# On 2026-09-04 a Mac lost Wi-Fi because its Smallstep EAP-TLS client cert had
# expired that morning. Client certs are minted for 2160h (90d) like the server
# cert, the fleet enrolled in one burst in June, and nothing renews them — so
# 136 devices sat inside a three-day expiry window with zero ACME orders
# reaching the CA in the previous 48 hours. FreeRADIUS reports it only as
#   eap_tls: (TLS) OpenSSL says error 10 : certificate has expired
# on the affected device's auth attempt. Nothing else moves: the daemon is
# healthy, radius_down stays green, radius_no_accepts stays green (every device
# whose cert has not aged out yet still authenticates fine), and the CA is up.
#
# TWO monitors, because they answer different questions with different lead
# times, and folding them together produces a monitor that never clears:
#
#   radius_client_cert_expiring  certs still valid but due within 48h — the
#                                warning shot, fires before anyone is locked
#                                out, actionable by forcing a profile re-push
#   radius_client_cert_expired   devices already rejected for an expired cert —
#                                someone has lost Wi-Fi right now
#
# The gauge deliberately excludes already-expired certs (see
# radius-client-cert-metrics.sh), so one decommissioned Mac that stops renewing
# can't pin the "expiring" monitor above zero forever. Being permanently red is
# how a monitor gets muted and stops being a monitor.
resource "datadog_monitor" "radius_client_cert_expiring" {
  count = local.smallstep_datadog_enabled && var.radius_trust_mode != "okta" ? 1 : 0
  name  = "EAP-TLS client certificates nearing expiry"
  type  = "metric alert"

  # max across hosts, not sum: both RADIUS nodes emit, and a device that
  # authenticates against only one of them appears in that node's log alone.
  # Summing would double-count every device that has hit both.
  query   = "max(last_4h):max:radius.client_cert.expiring_soon{service:freeradius,window:48h} > 10"
  message = "{{value}} device certificate(s) issued by the Smallstep Wi-Fi CA expire within 48 hours (warning >0, critical >10). Nothing renews these automatically — an expired client cert is a per-device Wi-Fi lockout that FreeRADIUS reports only as `eap_tls: (TLS) OpenSSL says error 10 : certificate has expired`. Force a re-issue by re-pushing the Campus Wi-Fi ACME profile to the affected hosts from fleet-gitops; check `radius.client_cert.min_days_until_expiry` and the 14d window for the shape of the wave. NO DATA means radius-client-cert-metrics.timer has stopped emitting.${local.dd_notify}"

  monitor_thresholds {
    critical = 10
    warning  = 0
  }

  notify_no_data    = true
  no_data_timeframe = 720

  # Hourly gauge: the default require_full_window would wait forever for a
  # densely-populated 4h window. Same reasoning as radius_server_cert_expiry.
  require_full_window = false

  tags = ["service:radius", "managed-by:terraform"]
}

resource "datadog_monitor" "radius_client_cert_expired" {
  count = local.datadog_enabled ? 1 : 0
  name  = "EAP-TLS client certificate expired (device locked out)"
  type  = "log alert"

  # Expired TLS certificates cannot establish a verified device identity. In
  # inventory mode count rejection events instead of silently dropping devices
  # without serials; this measures retries, not unique affected devices.
  query   = try(var.radius_vlan_policy.certificate_inventory, false) ? "logs(\"service:radius-auth @event:Access-Reject @reject_reason:\\\"*certificate has expired*\\\"\").index(\"*\").rollup(\"count\").last(\"1h\") > 5" : "logs(\"service:radius-auth @event:Access-Reject @reject_reason:\\\"*certificate has expired*\\\"\").index(\"*\").rollup(\"cardinality\", \"@serial\").last(\"1h\") > 5"
  message = try(var.radius_vlan_policy.certificate_inventory, false) ? "{{value}} RADIUS rejection event(s) in the last hour presented an EXPIRED client certificate (warning >0, critical >5). This counts retries, not unique devices: expired TLS cannot establish a verified device identity. Inspect the matching logs by calling_station, src_ip and site_name; raw_identity and cert_cn are unverified diagnostic claims. Correlate with Fleet certificate inventory and re-deliver the affected Wi-Fi profile. Cross-check radius_client_cert_expiring for a renewal wave.${local.dd_notify}" : "{{value}} device(s) were rejected by RADIUS in the last hour for presenting an EXPIRED client certificate — they have no Wi-Fi (warning >0, critical >5). Identify them with `@reject_reason:\"*certificate has expired*\"` grouped by `@serial`, then re-push the Campus Wi-Fi ACME profile from fleet-gitops to force a fresh cert. If this fires in numbers, cross-check `radius_client_cert_expiring` — a wave means the renewal path is broken fleet-wide, not that one device drifted.${local.dd_notify}"

  monitor_thresholds {
    critical = 5
    warning  = 0
  }

  notify_no_data = false
  tags           = ["service:radius", "managed-by:terraform"]
}

# ACME issuance stalled — the earliest possible warning, weeks ahead of any
# expiry monitor. If devices are renewing, wifi-acme signs certs continuously;
# a flat 24h means the renewal path has stopped and every cert in the fleet is
# now on a countdown.
#
# GATED OFF BY DEFAULT, and deliberately so: there is no device-side renewal
# mechanism yet (macOS does not re-order the com.apple.security.acme payload on
# its own), so issuance IS near-zero today and this monitor would fire
# immediately and stay red. Shipping it pre-wired means the day renewal starts
# working it is one tfvars line away, instead of being rediscovered after the
# next wave. Flip enable_acme_issuance_monitor once issuance is steady.
resource "datadog_monitor" "stepca_no_issuance" {
  count = local.smallstep_datadog_enabled && var.enable_acme_issuance_monitor ? 1 : 0
  name  = "Smallstep CA issuing no ACME certificates"
  type  = "metric alert"

  query   = "sum(last_24h):sum:smallstep.x509.signed.count{provisioner:wifi-acme}.as_count() <= 0"
  message = "step-ca has signed zero wifi-acme certificates in 24 hours. With device renewal working this metric is never flat — a zero means devices have stopped ordering, and every EAP-TLS client cert in the fleet is now counting down to a lockout wave with no replacement coming. Check the ACME directory is reachable (`curl https://${var.smallstep_ca_dns_name}/acme/${var.smallstep_acme_provisioner_name}/directory`), then the authorizing webhook (`journalctl -u acme-authz-webhook`) for deny decisions.${local.dd_notify}"

  monitor_thresholds {
    critical = 0
  }

  notify_no_data      = true
  no_data_timeframe   = 1440
  require_full_window = false

  tags = ["service:smallstep-ca", "managed-by:terraform"]
}

# -----------------------------------------------------------------------------
# Log pipeline for step-ca (source:stepca)
#
# step-ca writes TWO line formats to the tee'd file:
#   - JSON request log:  {"time":"2026-06-04T01:07:39Z","level":"info",
#                         "method":"GET","path":"/scep/...","status":200,...}
#   - plain-text ops log: 2026/06/04 01:04:58 Serving HTTPS on :8443 ...
#
# This pipeline parses both: extracts the real event time (so Datadog uses it
# instead of ingestion time), pulls structured attributes from JSON, strips the
# leading timestamp from text lines, and maps level -> log status.
# -----------------------------------------------------------------------------

resource "datadog_logs_custom_pipeline" "stepca" {
  count      = local.smallstep_datadog_enabled ? 1 : 0
  name       = "Smallstep step-ca"
  is_enabled = true

  filter {
    query = "source:stepca"
  }

  # 1. Parse JSON request lines into attributes, and text lines into date+msg.
  processor {
    grok_parser {
      name       = "step-ca grok"
      is_enabled = true
      source     = "message"
      # %%{ escapes Terraform template interpolation so the literal grok
      # token %{...} reaches Datadog. First matching rule wins: JSON lines
      # merge their keys to the event root; text lines yield text_date + text_msg.
      grok {
        support_rules = ""
        match_rules   = <<-GROK
          stepca_json %%{data::json}
          stepca_text %%{date("yyyy/MM/dd HH:mm:ss"):text_date}\s+%%{data:text_msg}
        GROK
      }
    }
  }

  # 1b. Explode the nested "response" attribute. step-ca's ACME/SCEP request
  #     logs carry the API response body as a JSON *string* in "response", which
  #     Datadog otherwise stores as one opaque string. %%{data:response:json}
  #     parses the WHOLE object recursively, so every key across all response
  #     shapes is surfaced under response.* automatically:
  #       - order:     id, status, expires, identifiers[].{type,value}, notBefore,
  #                    notAfter, authorizations[], finalize, certificate
  #       - authz:     identifier.{type,value}, status, challenges[].{type,status,
  #                    token,url}, wildcard, expires
  #       - challenge: type, status, token, validated, url
  #       - account:   status, orders
  #       - directory: newNonce, newAccount, newOrder, revokeCert, keyChange
  #     Non-JSON responses (some errors) simply don't match and pass through.
  processor {
    grok_parser {
      name       = "Parse nested response JSON"
      is_enabled = true
      source     = "response"
      grok {
        support_rules = ""
        # Named target ":response:json" nests the parsed keys under "response.*"
        # (response.status, response.identifier.value, response.expires, ...).
        # An UNNAMED %%{data::json} would merge to the event root and collide
        # with the top-level "status" (HTTP status) field.
        match_rules = <<-GROK
          stepca_response %%{data:response:json}
        GROK
      }
    }
  }

  # 1c. Unify the attested device serial into a single facetable attribute.
  #     The permanent-identifier (device serial) appears in TWO shapes depending
  #     on the ACME endpoint:
  #       - order responses:  response.identifiers[0].value  (array, plural)
  #       - authz responses:  response.identifier.value      (object, singular)
  #     Remap both into response.serial so you can facet/group on one field.
  #     attribute_remapper takes the first source present, so a given log line
  #     (only ever one shape) maps cleanly.
  processor {
    attribute_remapper {
      name                 = "Unify response serial"
      is_enabled           = true
      sources              = ["response.identifier.value", "response.identifiers.0.value"]
      source_type          = "attribute"
      target               = "response.serial"
      target_type          = "attribute"
      preserve_source      = true
      override_on_conflict = false
    }
  }

  # 2. Official timestamp: prefer the JSON "time" field, else the text date.
  processor {
    date_remapper {
      name       = "Define event timestamp"
      is_enabled = true
      sources    = ["time", "text_date"]
    }
  }

  # 3. Clean message: for text lines use the stripped message; JSON lines keep
  #    their "msg" (often empty for request logs — the attributes carry signal).
  processor {
    message_remapper {
      name       = "Define message"
      is_enabled = true
      sources    = ["text_msg", "msg"]
    }
  }

  # 4. Log status from step-ca's level (info/warn/error).
  processor {
    status_remapper {
      name       = "Define status from level"
      is_enabled = true
      sources    = ["level"]
    }
  }

  # 5. Map HTTP status to a standard attribute for faceting/coloring.
  processor {
    attribute_remapper {
      name                 = "Map status -> http.status_code"
      is_enabled           = true
      sources              = ["status"]
      source_type          = "attribute"
      target               = "http.status_code"
      target_type          = "attribute"
      preserve_source      = true
      override_on_conflict = false
    }
  }
}
