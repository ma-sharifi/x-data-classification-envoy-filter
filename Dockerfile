# Run "mvn package" first.
FROM eclipse-temurin:21-jre
COPY target/filter.jar /filter.jar
USER 1000
ENTRYPOINT ["java", "-jar", "/filter.jar"]
CMD ["/config/filter.yaml"]
