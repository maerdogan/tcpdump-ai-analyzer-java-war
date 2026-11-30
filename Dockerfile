# pcap-analyzer on Tomcat 11 and Java 17 from Wolfi, a glibc distribution whose packages are rebuilt as soon as a fix is out,
# so the image carries no known vulnerabilities. The WAR carries its own tshark, so the image needs nothing else.
#   docker build -t pcap-analyzer-war .
#   docker run -d -p 8080:8080 -v pcap-analyzer-data:/data pcap-analyzer-war
FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src src
RUN mvn -q -B -DskipTests package
WORKDIR /out
RUN jar xf /src/target/pcap-analyzer.war

FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7
# Tomcat's error pages show no stack trace or version, and nothing is deployed at run time.
# Tomcat's program stays in /usr/share/tomcat; /usr/local/tomcat is the instance: its settings, the unpacked app, and the folders
# Tomcat writes (logs, temp, work), which belong to the app's user. Tomcat never writes into webapps, so the root may be read-only.
RUN apk add --no-cache tomcat-11.0-openjdk-17 openjdk-17-jre curl \
    && addgroup -g 10001 tomcat && adduser -D -H -u 10001 -G tomcat tomcat \
    && mkdir -p /usr/local/tomcat/webapps /usr/local/tomcat/logs /usr/local/tomcat/temp /usr/local/tomcat/work /usr/local/tomcat/conf/Catalina/localhost /data \
    && cp -r /usr/share/tomcat/conf/. /usr/local/tomcat/conf/ \
    && sed -i 's#unpackWARs="true" autoDeploy="true">#unpackWARs="false" autoDeploy="false">\n        <Valve className="org.apache.catalina.valves.ErrorReportValve" showReport="false" showServerInfo="false"/>#' /usr/local/tomcat/conf/server.xml \
    && chown -R 10001:10001 /usr/local/tomcat/logs /usr/local/tomcat/temp /usr/local/tomcat/work /usr/local/tomcat/conf/Catalina /data \
    && rm -rf /var/cache/apk
COPY --from=build /out /usr/local/tomcat/webapps/ROOT
# The heap follows the container's memory limit; the other options are those of the setenv.sh for a server.
ENV CATALINA_HOME=/usr/share/tomcat CATALINA_BASE=/usr/local/tomcat JAVA_HOME=/usr/lib/jvm/java-17-openjdk \
    PCAP_ANALYZER_WORKDIR=/data \
    CATALINA_OPTS="-XX:InitialRAMPercentage=10 -XX:MaxRAMPercentage=70 -Xss1m -XX:+UseG1GC -XX:G1HeapRegionSize=4m -XX:MaxGCPauseMillis=200 -XX:G1PeriodicGCInterval=60000 -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:+UseStringDeduplication -XX:MaxMetaspaceSize=256m -XX:+ExitOnOutOfMemoryError"
USER 10001:10001
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD curl -fsS -o /dev/null http://127.0.0.1:8080/login || exit 1
CMD ["/usr/share/tomcat/bin/catalina.sh", "run"]
