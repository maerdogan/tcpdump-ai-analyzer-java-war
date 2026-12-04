# PCAP Analyzer 0.9.0: features

PCAP Analyzer finds out why HTTP requests are slow, from a packet capture. It reads captures with tshark on your own server, needs no internet access, and explains in plain words where the time went: connection setup, network delay, service time, data transfer or packet loss.

This document lists everything the application does as of version 0.9.0. Version 1.0.0 follows once the design of the AI analysis is final.

## Editions

The same pages, texts and analysis come in two editions, each in its own repository.

| | Python edition | Java edition |
|---|---|---|
| Repository | [tcpdump-ai-analyzer-python](https://github.com/maerdogan/tcpdump-ai-analyzer-python) | [tcpdump-ai-analyzer-java-war](https://github.com/maerdogan/tcpdump-ai-analyzer-java-war) |
| Runs on | Python 3.11+ with FastAPI | Java 17+ on Tomcat 10.1+ |
| Installs | Docker or Podman, Kubernetes (manifests, Helm chart), systemd, a Linux folder without root or internet (glibc 2.26+, and 2.17 for CentOS 7) | One WAR for any Tomcat, a Dockerfile on the official Tomcat image, a Compose file and Kubernetes manifests |
| tshark | Bundled in the image and the Linux folder, else 4.0+ from the system | Bundled in the WAR with its own loader and libraries, for Linux x86_64 |
| Results | One DuckDB file per analysis | JSON per analysis |

[Differences between the editions](#differences-between-the-editions) lists what only one of them has.

## Taking a capture

- **Capture guide.** Ready `tcpdump` commands for a Linux server, a pod (through `nsenter`) and a worker node, including VXLAN, Geneve and `tcpdump -i any`. The commands stop near the size limit.
- **`tools/pcap-collect.sh`** (Python edition) captures on servers, pods and worker nodes at the same time and uploads the result. Ctrl-C keeps what was captured, and packets the kernel dropped are reported.
- **Both sides of a load balancer.** Capture in front of and behind a NetScaler or another proxy at the same time to see what it adds.

## Uploading

- pcap, pcapng and NetScaler traces (nstrace), also gzip compressed. Unpacking stops at the size limit.
- Captures in several parts, joined in time order, with `mergecap` when the system has it and with tshark alone otherwise.
- Up to 1000 MB. A capture over 100 MB is read in parts of whole connections, so a 1 GB capture with 1.6 million packets took under 3 minutes and peaked near 700 MiB (Python edition).
- Wrong files are named: ZIP, 7-Zip, RAR, bzip2, xz and tar archives, key logs, certificates and text files chosen as the capture. zstd and lz4 are refused because their real size cannot be checked.
- **HTTPS decryption** with one or more TLS key logs, such as the client and server legs of a NetScaler, up to 512 MB together. A key log over 8 MB is cut to the sessions in the capture. An RSA private key must be PEM; a `.pfx` gets the `openssl` command that converts it.
- **Filters before the analysis:** IP or CIDR, port, time range, a Wireshark display filter picked from a list of presets (such as TLS handshakes, DNS errors or TCP retransmissions), and Decode As rules such as `tcp.port==9000,http`.
- A time limit for each analysis, and a cancel button. A stopped analysis leaves no files behind.

## Request timing

- **HTTP/1.1 and HTTP/2**, each request split into send, wait, service, first byte, transfer and total time.
- **Round trip time on each side** of a connection, the capture point, and service time without the network delay.
- **DNS time** from the first query of a lookup, with Kubernetes `ndots:5` search domains and resent queries.
- **URL shapes** such as `/users/{id}` that group similar addresses.
- **WebSocket** upgrades measured on their own, so a long-lived connection does not count as slow.
- **gRPC** status from HTTP/2 trailers.
- **`Expect: 100-continue`**, pipelined requests, kept-open connections and responses whose first copy on the wire was a resend are read correctly.
- **Capture ended first:** a request the capture stopped right after is not counted as unanswered.

## Explanations

- **Root cause of each slow request in plain language,** from a bundled knowledge base that runs offline:

  | Cause | Meaning |
  |---|---|
  | Slow service | The server took long before its first byte. |
  | Network delay | Round trip time took the largest share. |
  | Packet loss | Retransmissions cost the time. |
  | Slow client | The receiver closed its TCP window. |
  | Slow transfer | The body took long to arrive. |
  | Slow upload | The request took long to send. |
  | Queueing | The request waited for an earlier response on the same connection. |
  | Delayed ACK | A sender waited for a late ACK. |
  | Slow connect | The TCP handshake took long. |
  | Slow TLS | The TLS handshake took long. |
  | Gateway error | A proxy returned 502, 503 or 504. |
  | No response | No answer arrived before the capture ended. |
  | Connection reset | The connection ended with RST before an answer. |
  | Incomplete response | Fewer bytes arrived than Content-Length said. |

- Each cause and issue says what it means, what this capture shows, three checks to make next, the common misreading and the sources behind it. The explanation is laid out in columns, and the longer parts open on demand.
- **Capture trust:** high, medium or low, with the reasons, such as packets the capture missed, one-way traffic or connections cut at either end.
- **Warnings** for TLS connections that started before the capture (a key log cannot be matched to them), traffic that stayed encrypted, and the same requests seen on two connections, as on both sides of a NAT.

## Issues

Problems ranked by weight. Each lists its requests or packets, kinds and addresses.

- Slow requests, failed requests, gateway errors, resets and requests without a response.
- A server out of line with its peers behind a load balancer.
- HTTP/2 flow control waits, stream resets (RST_STREAM) and GOAWAY with their error names.
- gRPC errors, health checks and requests sent again after a failed attempt.
- A SYN answered with a plain ACK instead of a SYN-ACK, because the server still held an older connection on the same ports.
- "Client certificate asked for but not sent" in mutual TLS.
- What Wireshark's expert information shows on single packets: malformed packets, ICMP and ICMPv6 destination unreachable with their reason, DNS errors such as NXDOMAIN and SERVFAIL, invalid TCP flags, reused ports, ECN congestion marks and SACK blocks.
- Packets the capture itself dropped, read from the interface statistics of a pcapng file.
- The NetScaler reset reason, read from the window field of an RST packet when it is a documented code.

## Views of a capture

- **Overview:** a scoreboard of successful and failed requests, where the time went, traffic over time (requests, errors, 95th percentile, retransmissions and open connections) and the slowest requests. Holding the pointer over a slow request shows where its time went. A period chosen on the chart narrows the other tables.
- **URLs:** time, count and errors per URL shape, with a report of URLs over their targets.
- **Connections:** every TCP connection with its number, start time, server name, packets, bytes and slowest requests. A connection page shows its requests on one time axis (saved as PNG or SVG), every packet in order as Wireshark's packet list does (up to 5,000), Stevens, throughput, round trip and window graphs, its flow graph, Follow TCP stream as text, hex or HTTP, and Follow HTTP stream with headers and the start of each body.
- **Requests:** each request with its time breakdown, cause, headers and masked content.
- **Inspect traffic:** filter by source, source port, destination, port, type, URL and size. It lists all matching traffic most requests first, the 10 most called flows (selecting one inspects it), the total time per URL shape in sortable columns, each URL over time (phases stacked per time bucket, the 95th percentile as a dashed line, requests and failed requests as bars), and the slowest requests filtered by text, status class and a duration range in milliseconds, in pages of 30.
- **Servers:** each backend's requests, times, errors and resets, with the odd one out marked.
- **TLS, without a key:** versions, ciphers, ALPN, resumed sessions, unanswered ClientHello, alerts, failed handshakes, certificate end dates, chain lengths, the first certificate to expire, and client certificates of mutual TLS.
- **Statistics,** as Wireshark's Statistics menu: protocol hierarchy, packet lengths, UDP and Ethernet conversations, MAC and IP endpoints (with GeoIP country and ASN when `PCAP_ANALYZER_GEOIP_DIR` is set), an IO graph and a flow graph for a preset display filter, HTTP load distribution and request sequences, QUIC connections with their handshake time and, with a key log, HTTP/3 requests.
- **Service response times** for LDAP, Kerberos, SMB2, Kafka, SMTP, DCERPC, MQTT, AMQP and FTP: requests, answers, errors, average, 95th percentile and slowest per operation and per server.
- **VoIP:** SIP calls with caller, callee, state, final answer, time to ringing, time to answer and talk time; RTP streams with lost, out of order and duplicate packets, the largest gap and RFC 3550 jitter, also without the SIP that set them up.
- **Export Objects** for HTTP, SMB, TFTP, FTP, e-mail and DICOM, kept with the analysis up to 200 MB.
- **Case notes:** a case number, tags and notes on an analysis, searchable, and printed in the HTML report.

## Proxies, gateways and tunnels

- **NetScaler traces** with both legs linked by their PCB numbers, and the NetScaler's own round trip.
- **PROXY protocol v1 and v2:** the client before the proxy, per connection and request.
- **The original client** from forwarded headers, tried in order from `PCAP_ANALYZER_CLIENT_IP_HEADER`, then from PROXY protocol.
- **Envoy's `x-envoy-upstream-service-time`:** the upstream time and the gateway's own time per request.
- **Health checks** by path and user agent; `PCAP_ANALYZER_HEALTH_PATHS` adds paths.
- **Tunnels:** VXLAN, Geneve, GRE and IP-in-IP show the addresses inside.
- **`tcpdump -i any`:** extra copies of packets seen on several interfaces, also GSO frames cut differently, are removed and counted instead of looking like retransmissions. A connection seen with a Service address and again with a pod address after NAT is counted once.

## Comparing captures

- **Compare** two captures side by side, before and after a change, with changes per URL and phase and separate filters for each side.
- **What a load balancer adds,** measured from its two sides: median and 95th percentile of added time per URL, kept apart from service time, with the match rate and a confidence.
- **Matching the same request at two points** exactly by W3C `traceparent` or a request ID header (`PCAP_ANALYZER_REQUEST_ID_HEADER`, `x-request-id` by default), otherwise in two passes by method, URL, status and time. The drift between the two capture clocks is estimated and taken out, and a known clock difference can be given.
- **Baseline:** later captures of the group list the URLs that got slower, started failing or are new. Each group has its own.
- **Trend:** one URL across the captures of the group.
- **Limits:** a slow request limit and targets per URL pattern.

## AI analysis

The AI analysis is a preview. Its final design comes with version 1.0.0.

- **Settings → AI** (admins): the AI tool the app runs in the background (opencode for now), its JSON configuration, and the model, picked from the models of the providers connected on this host. The admin chooses which models users may pick. The settings are kept encrypted, since they may hold keys. `PCAP_ANALYZER_OPENCODE` names the program when it is not on the PATH.
- **AI analysis tab** on a capture (Java edition): for each service, two groups of requests are compared by the chosen model, one around the percentile of the mean of p50 and p90 and one at p12.5 to p15. The exact question is shown before it is sent, and the model can be changed for one question.
- **Privacy:** IP addresses, card numbers, national ID numbers, e-mail addresses and IBANs can be replaced by labels before anything is sent.
- **Follow-up questions** in the same conversation, with a model choice for each. A running analysis can be stopped, and its page refreshes every 10 seconds with a countdown.
- Without the AI tool, the rest of the application works as before; the explanations above never need a model.

## Exports and reports

- Tables as CSV, Excel and JSON, written while they are sent so memory does not grow with the number of requests.
- Charts as PNG and SVG.
- A single-file HTML report with the case notes.
- HAR of all or filtered requests.
- One TCP connection as a PCAP file that Wireshark can reassemble.
- Secrets in headers, URLs and bodies are masked before anything is saved, in every view and export. Raw captures, PCAP exports and exported objects are never masked.

## Users, roles and groups

- **Sign-in page and sign-out.** The first sign-in is `admin` / `admin`, and a new password is asked at once. Passwords need at least 12 characters and may not be `admin` or the user name. Local users change their password at the first sign-in and after an admin resets it.
- **Roles:** viewer (opens and exports), analyst (also uploads, deletes the captures they uploaded, writes notes, sets a baseline and saves filters) and admin (also users, preferences, API tokens, the activity log, encryption and AI settings, and every group). Anything a role may not do answers `403`.
- **Groups keep captures apart.** Each capture records its uploader and group. A user sees only the captures of their own group on every page, export, comparison, trend, baseline, job and API call; others answer `404`. Admins see all groups. Only the uploader or an admin may delete a capture. Delete all on the captures list removes every capture the user may delete, after asking to confirm.
- **Users** have a user name, full name, employee ID, group, role, and a local password or LDAP sign-in. Groups have a description; a group that still has users cannot be deleted. The setup admin cannot be changed or deleted.
- **LDAP and Active Directory:** `ldap://` or `ldaps://` on any port, a service account, a base DN and a user filter with `{0}`, such as `(sAMAccountName={0})`. The user is found with the service account, the name escaped as RFC 4515 says, and signs in by binding as that user. Empty passwords are refused. The group and role still come from the app. `ldaps://` checks the server certificate against the system's trusted certificates or `PCAP_ANALYZER_LDAP_CA_FILE`. The admin can test the connection and find a user.
- **Lockout** for 5 minutes after 5 failed sign-ins from one address, or 30 from all addresses. Forwarded headers are believed only from `PCAP_ANALYZER_TRUSTED_PROXIES` (Python edition).
- **Sessions:** the session id changes at sign-in, form tokens are tied to the session on everything that changes data, and a password reset or a deleted user ends that user's sessions.

## Encryption at rest

Everything in the data folder is encrypted: captures, analyses, cached statistics, exported objects, notes, users and groups, LDAP and AI settings, preferences, baselines, saved filters, API tokens and the activity log.

- Each file has its own AES-256-GCM key and is encrypted in 1 MiB segments, so a changed, reordered or cut file is found.
- File keys are wrapped with an RSA-2048 data key pair (OAEP, SHA-256); writing needs only its public half.
- The data private key is sealed with a key derived from a 16-character master key (PBKDF2-HMAC-SHA256, 310,000 rounds).
- The master key is wrapped with a second RSA-2048 key pair, sealed with the setup admin's password. A new password or master key rewraps one key; no file is rewritten.
- tshark reads an encrypted capture through a pipe, decrypted as it is read.
- In the Python edition, analysis databases use DuckDB's own encryption where its `httpfs` extension is installed, and are otherwise encrypted whole and read from a private copy that is removed right after.
- **First setup:** after the new password, the setup admin sets the master key on **Settings → Encryption**, which encrypts what is already there. After every restart nothing can be read until the setup admin signs in; others see a waiting page. The setup admin can show and change the master key.
- **Tampering:** a file that was changed, cut, left plain or brought from another install raises a notice for admins on every page and is listed on the Encryption page. Files are checked when read and the whole folder every hour.

## Activity log and retention

- The **activity log** says who did what, on what, from where, when and how it ended. Each line holds the time, the user with their role and group (and whether an API token was used), the address, browser, method and path, the event, the target (the capture's file name and id, or the user, group, token or setting changed), the outcome (done, refused or failed) and a detail, such as a user's role before and after a change.
- It records sign-ins and failed sign-ins, sign-outs, password changes, uploads and finished or failed analyses, opened and compared captures, captures read through the API, downloads, followed connections, notes, baselines, deletions (one line per capture on Delete all), removals after the retention time, refused requests (a role that may not, a capture of another group, a wrong form token), users, groups, tokens, LDAP, AI and encryption changes, and files changed by hand.
- The Activity log page filters by user, event, outcome and text, links to captures that still exist, and downloads the filtered lines as CSV; the download itself is logged.
- With `PCAP_ANALYZER_AUDIT_STDOUT=1` each line is also printed as JSON (`{"audit": {...}}`) on standard output, for a log collector or SIEM. The log in the data folder is kept encrypted line by line in a file whose name says nothing about it, so lines are added while the data is locked too.
- **Retention:** an analysis nobody opened for `PCAP_ANALYZER_TTL_DAYS` days (7 by default) is deleted at start and every hour, counting from its last view. Leftover temporary files that can hold captures or keys are removed too.

## REST API, command line and CI

- **REST API** under `/api/v1`, with a user's name and password or with tokens made and revoked in Preferences; a token can be made for one group. Upload a capture with the same options as the page, follow the job, list, read and delete analyses, and read any section: overview, URLs, connections, hosts, issues, slowest, statistics, services, VoIP and check. See [the README](../README.md#rest-api).
- **`check`** on the API and the command line exits with code 2, or answers `"ok": false`, when an analysis breaks a 95th percentile, error rate or slowest request limit, for CI.
- **Command line:** `analyze` (with `--keylog` more than once, `--rsa-key`, `--host`, `--port`, a display filter and Decode As), `inspect`, `list` and `check` in both editions; `report`, `connection`, `compare`, `delete`, `purge`, `serve` and `hash-password` in the Python edition, `set-password` in the Java edition.

## Interface

- Turkish, English, German and Spanish. Turkish is the default; each user picks another, and reports and exported column titles follow.
- The Heap Analyzer's look: a light top bar with the menu, Settings and the signed-in user (language, sign-out, version) as drop-down menus, and the views of the open capture as tabs with the URL search below it. On narrow screens the menu takes a row of its own.
- Soft backgrounds, at least 4.5:1 text contrast, sortable tables with clear column titles, and explanations that use the full width of their box.

## Running and operating

- **Python edition:** a container image (also as a file for hosts without internet), Compose with CPU, memory and process limits, Kubernetes manifests with a NetworkPolicy and a Gateway API example, a Helm chart, a systemd unit with a tight sandbox, and Linux folders that run without root, Docker or internet on glibc 2.26+ and on CentOS 7 (glibc 2.17). tshark runs with CPU and file limits and, where the host allows, without network in its own namespaces or under Landlock.
- **Java edition:** one WAR for any Tomcat 10.1+, which carries its own tshark and needs nothing else on the server: no glibc, shell or `tar`, and a work folder mounted `noexec` is skipped for a temp folder. A Dockerfile on the official Tomcat image (non-root, read-only root possible, heap from the memory limit), a Compose file and Kubernetes manifests with a volume claim, a restricted security context and probes.
- HTTPS directly (`--cert`, `--key`) or behind a proxy, HSTS when HTTPS is on, and security headers on every answer.
- `tools/smoke.py` walks through a running install from sign-in to deletion, and CI installs Compose, systemd and the Linux folder on several distributions before every release.
- A `v*` tag runs every test and install check, then publishes the image, a GitHub Release, an SBOM and a signed record of how the image was built.

## Differences between the editions

| Only in the Python edition | Only in the Java edition |
|---|---|
| Reading captures near 1 GB in parts of whole connections | The AI analysis tab on a capture |
| HTTP/3 requests as rows in the request lists | One WAR that runs on any Tomcat without anything installed |
| Expert-information views besides the issue list | |
| The job queue page; uploads on the page are analyzed in the background | |
| tshark in its own namespaces or under Landlock, the lockout with trusted proxies | |
| The commands `serve`, `report`, `connection`, `compare`, `delete`, `purge` and `hash-password` | The command `set-password` |

## Testing

- Synthetic captures with known timings (`tools/gen_samples.py`), real Linux traffic with known delays in a network namespace lab (`tools/lab.py`), and production captures from a Linux server, a `tcpdump -i any` host, a Kubernetes node, a pod, an NGINX Ingress pod and both sides of a load balancer, compared with tshark and the client's own timings.
- Results read in parts match those read in one pass.
- tshark 4.4 and 4.6. The Java edition was checked against tshark's own request counts and on synthetic HTTP/2, SMTP, FTP, SIP and RTP captures.
