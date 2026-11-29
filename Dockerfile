# pcap-analyzer on the official Tomcat image. The WAR carries its own tshark, so the image needs nothing else.
#   docker build -t pcap-analyzer-war .
#   docker run -d -p 8080:8080 -v pcap-analyzer-data:/data pcap-analyzer-war
FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src src
RUN mvn -q -B -DskipTests package \
 && mkdir /out && cd /out && jar xf /src/target/pcap-analyzer.war

FROM tomcat:10.1-jre17-temurin
# Tomcat's sample apps go; the app is unpacked already, so Tomcat never writes into webapps and the root may be read-only.
# Tomcat's own folders that it writes (logs, temp, work) and the data folder belong to the app's user.
RUN rm -rf /usr/local/tomcat/webapps /usr/local/tomcat/webapps.dist \
 && mkdir -p /usr/local/tomcat/webapps /usr/local/tomcat/conf/Catalina/localhost /data \
 && chown -R 10001:0 /usr/local/tomcat/logs /usr/local/tomcat/temp /usr/local/tomcat/work /usr/local/tomcat/conf/Catalina /data \
 && chmod -R g=u /usr/local/tomcat/logs /usr/local/tomcat/temp /usr/local/tomcat/work /usr/local/tomcat/conf/Catalina /data
COPY --from=build /out /usr/local/tomcat/webapps/ROOT
# The heap follows the container's memory limit; the other options are those of the setenv.sh for a server.
ENV PCAP_ANALYZER_WORKDIR=/data \
    CATALINA_OPTS="-XX:InitialRAMPercentage=10 -XX:MaxRAMPercentage=70 -Xss1m -XX:+UseG1GC -XX:G1HeapRegionSize=4m -XX:MaxGCPauseMillis=200 -XX:G1PeriodicGCInterval=60000 -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:+UseStringDeduplication -XX:MaxMetaspaceSize=256m -XX:+ExitOnOutOfMemoryError"
USER 10001
VOLUME /data
EXPOSE 8080
