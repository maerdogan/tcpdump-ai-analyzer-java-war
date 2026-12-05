# pcap-analyzer-py-java-war

Find out why HTTP requests are slow, from a packet capture. This is the **Java / WAR port** of [tcpdump-ai-analyzer-python](https://github.com/maerdogan/tcpdump-ai-analyzer-python): the same pages, texts and analysis, packaged as a WAR for Tomcat 10.1+, plus a command line jar.

Upload a PCAP and see where the time went: connection setup, network delay, service time, data transfer, or packet loss. It runs on your own server, needs no internet access, and reads captures with tshark.

> [!WARNING]
> Do not expose this application to the internet. It is built for private networks and has had no independent security review. Users sign in on a sign-in page, locally or through LDAP, and sign out from the top bar; scripts use HTTP Basic or a token on the API. Users see only their own group's captures. Everything in the data folder is encrypted; after a restart nothing can be read until the setup admin signs in.

It shows the same pages as the Python version, in Turkish, English, German and Spanish. Every feature of both editions, version 0.9.0, is listed in [docs/features.md](docs/features.md).

Requires Java 17+ and Maven 3.9+ to build. The WAR needs nothing else on the server: it carries its own tshark 4.6 for Linux x86_64 with its own musl loader and libraries, and starts it through that loader, so it runs on any distribution, on Alpine and on images without a shell or `tar`. It is unpacked on first use into the work folder, or, when that folder may not run programs (`noexec`), into Tomcat's or the system's temp folder. Captures in parts are joined with `mergecap` when the system has it, else with tshark alone. On other CPUs, install tshark 4.0+ or set `PCAP_ANALYZER_TSHARK`.

### Tomcat

```bash
mvn package                      # builds target/pcap-analyzer.war
cp target/pcap-analyzer.war $CATALINA_BASE/webapps/
```

On a Tomcat of your own, hide the stack trace and version on Tomcat's error pages by adding this inside `<Host>` in `conf/server.xml`, as the Docker image does:

```xml
<Valve className="org.apache.catalina.valves.ErrorReportValve" showReport="false" showServerInfo="false"/>
```

Open `/pcap-analyzer/` and sign in as `admin` / `admin`; a new password is asked at once. The data is kept in `data` in Tomcat's instance folder; when Tomcat's user may not write there, the app uses `~/.pcap-analyzer` and says so in the log. Settings go in `$CATALINA_BASE/bin/setenv.sh`, for example:

```bash
export JAVA_HOME=/path/to/java17
export CATALINA_OPTS="-Xms256m -Xmx2g"
export PCAP_ANALYZER_WORKDIR=/var/lib/pcap-analyzer
```

### Docker

```bash
docker compose up -d --build     # http://localhost:8080/
```

The `Dockerfile` builds the WAR and puts it, unpacked, as the root app on Tomcat 11 and Java 17 from Wolfi, whose packages are rebuilt as soon as a fix is out, so the image carries no known vulnerabilities; Tomcat's error pages show no stack trace or version, and the image checks its own health. It runs as user 10001, keeps its data in the `/data` volume and sizes the heap from the container's memory limit. `docker-compose.yml` runs it with a read-only root, no capabilities and a 3 GB memory limit.

### Kubernetes

```bash
docker build -t REGISTRY/pcap-analyzer-war:VERSION . && docker push REGISTRY/pcap-analyzer-war:VERSION
kubectl apply -f k8s/pcap-analyzer.yaml     # after setting the image in the file
```

`k8s/pcap-analyzer.yaml` has the `pcap-analyzer` namespace, a volume claim for the data, one pod (the data and the sign-in sessions belong to one instance, so it is replaced, not scaled), and a service on port 80. The pod runs as a non-root user with a read-only root, without capabilities or a service account token, and Tomcat's own folders on an `emptyDir`. The probes use `/login`. Put an Ingress with TLS in front of it; after a restart the encrypted data opens again once the setup admin signs in.

## Settings

An admin can change these online on **Settings → Application settings**: `PCAP_ANALYZER_TTL_DAYS`, `PCAP_ANALYZER_TIMEOUT_S`, `PCAP_ANALYZER_KEEP_CAPTURE`, `PCAP_ANALYZER_TSHARK`, `PCAP_ANALYZER_OPENCODE`, `PCAP_ANALYZER_GEOIP_DIR`, `PCAP_ANALYZER_HEALTH_PATHS`, `PCAP_ANALYZER_CLIENT_IP_HEADER`, `PCAP_ANALYZER_REQUEST_ID_HEADER` and `PCAP_ANALYZER_AUDIT_STDOUT`. They are kept in `$CATALINA_BASE/conf/pcap-analyzer/settings.properties` (another file with `PCAP_ANALYZER_SETTINGS`, or `-Dpcap.analyzer.settings=`), win over the environment and take effect at once, without restarting Tomcat. The file can be edited by hand too; the app reads it again within a second. An emptied value gives the environment or the default back, and every change is in the activity log. The data folder, the setup admin and the password stay in the environment: the encryption and the portal depend on them. Each value can also be given as a system property in lower case with dots, such as `-Dpcap.analyzer.ttl.days=14`.

| Variable | Meaning |
|---|---|
| `PCAP_ANALYZER_WORKDIR` | Where analyses, users and settings are kept, all encrypted. Default: `data` in Tomcat's instance folder (`catalina.base`). |
| `PCAP_ANALYZER_ADMIN_USER` | Name of the setup admin. Default `admin`. |
| `PCAP_ANALYZER_ADMIN_PASSWORD` | Not needed. Without it the first sign-in is `admin` / `admin` and a new password must be chosen at once. If set, it is saved as a hash in `password.json` at the first start and ignored from then on, so remove it from the settings afterwards. |
| `PCAP_ANALYZER_TSHARK` | Path of tshark, when not the bundled one. Not needed on Linux x86_64. |
| `PCAP_ANALYZER_TTL_DAYS` | An analysis nobody opened for this many days is deleted, checked every hour. Default 7. |
| `PCAP_ANALYZER_AUDIT_STDOUT` | `1` prints each activity log line as JSON on standard output as well (catalina.out, or the container log), for a log collector or SIEM. |
| `PCAP_ANALYZER_KEEP_CAPTURE` | `0` deletes the capture after the analysis. Packets, graphs, followed streams, services and objects then are not available. |
| `PCAP_ANALYZER_TIMEOUT_S` | Time limit of one tshark run. Default 900. |
| `PCAP_ANALYZER_GEOIP_DIR` | Folder with MaxMind GeoLite2 Country and ASN files. |
| `PCAP_ANALYZER_REQUEST_ID_HEADER` | Header that follows a request through proxies. Default `x-request-id`. |
| `PCAP_ANALYZER_CLIENT_IP_HEADER` | Headers that carry the original client, comma separated, tried in order. Default `x-forwarded-for,x-real-ip,true-client-ip,x-client-ip,client-ip,forwarded`. A NetScaler adds its own with *Client IP header* on the service. |
| — | Users, groups and roles are managed by the admin under **Users**. They are kept in `users.json` in the work folder, passwords as PBKDF2 hashes. Each user sees only the captures uploaded in their group; admins see all. |
| `PCAP_ANALYZER_OPENCODE` | Path of the opencode program for the AI analysis (a preview until 1.0.0), when it is not on the PATH or in `~/.local/bin`. Without it, everything but the AI analysis works. The tool, its configuration and the models users may pick are set under **Settings → AI**. See [docs/ai-opencode.md](docs/ai-opencode.md). |
| `PCAP_ANALYZER_HEALTH_PATHS` | More health check paths, comma separated, besides `/healthz`, `/ready`, `/actuator/health` and the like. Requests to them are marked as health checks. |

## REST API

Create a token under Preferences, then send `Authorization: Bearer TOKEN`.

| Call | Result |
|---|---|
| `POST /api/v1/captures` | Upload with the form field `capture`; optional `keylog`, `rsa_key`, `more`, `host_a`, `host_b`, `port`, `start`, `end`, `display_filter`, `decode_as`. Returns `202` and a `job`. |
| `GET /api/v1/jobs/{job}` | `state`: `waiting`, `running`, `done`, `failed`. |
| `GET /api/v1/analyses`, `GET /api/v1/analyses/{id}` | Saved analyses. |
| `GET /api/v1/analyses/{id}/{section}` | `overview`, `urls`, `connections`, `hosts`, `issues`, `slowest`, `statistics`, `services`, `voip`, `check`. |
| `DELETE /api/v1/analyses/{id}` | Deletes an analysis. |

`/check?p95=0.5&error_rate=1&slowest=5` returns `"ok": false` with the limits that were broken, for CI.

## Command line

`mvn package` also builds `target/pcap-analyzer-cli.jar`, which uses the same engine and work folder as the web pages:

```bash
java -jar pcap-analyzer-cli.jar analyze capture.pcap --keylog keys.log --host 10.0.0.5 --port 8080
java -jar pcap-analyzer-cli.jar list
java -jar pcap-analyzer-cli.jar inspect ANALYSIS_ID --src 10.0.0.5 --dst 10.0.0.9 --port 8080
java -jar pcap-analyzer-cli.jar check ANALYSIS_ID --p95 0.5 --error-rate 1    # exit code 2 when a limit is broken
java -jar pcap-analyzer-cli.jar set-password
```

## Large captures

A connection that has closed and stayed quiet for five minutes of capture time is finished and its packets are freed, so memory stays low. A 450 MB capture was analyzed with a 400 MB heap in 19 seconds. The capture is fed to tshark through its standard input, so no copy of it is made.

## Not ported

HTTP/3 requests as rows in the request lists (QUIC connections and their stream counts are shown), the Python `serve` and `hash-password` commands (Tomcat serves the pages, and `set-password` replaces `hash-password`), and the Python version's job queue page (uploads through the web page are analyzed while the request waits; the REST API runs them as jobs). Also not ported: parts-based reading of captures near 1 GB (the Java version holds one analysis in memory, so give Tomcat enough heap) and expert-information views other than the issue list.

## Tests

`mvn package` runs the JUnit tests, which need tshark: they use `PCAP_ANALYZER_TSHARK`, else `tshark` from the PATH, and the encryption tests need `PCAP_ANALYZER_WORKDIR` set to an empty folder whose name contains `vault-test`. GitHub Actions (`.github/workflows/test.yml`) runs them on every push with the tshark the WAR carries, fails when a test was skipped, and keeps the built WAR as an artifact for 14 days.

## Notes

- Verified against tshark's own request counts on real captures, and on synthetic captures with HTTP/2, SMTP, FTP, SIP and RTP. GeoIP lookups and LDAP, Kerberos, SMB2, Kafka, DCERPC, MQTT and AMQP response times follow the Python logic but were not tried on real traffic.
- Texts and explanations are exported from the Python project's knowledge base.

